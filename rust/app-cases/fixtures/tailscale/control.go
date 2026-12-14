package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/tailscale/control/controlbase"
	"github.com/metacubex/tailscale/derp"
	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/net/stun"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/types/dnstype"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/nettype"
	"github.com/metacubex/tailscale/util/zstdframe"
	"github.com/miekg/dns"
	"go4.org/mem"
	"golang.org/x/net/http2"
)

type controlConfig struct {
	Listen            string                       `json:"listen"`
	PlainHTTP         bool                         `json:"plain_http,omitempty"`
	DerpListen        string                       `json:"derp_listen,omitempty"`
	Cert              string                       `json:"cert"`
	Key               string                       `json:"key"`
	DerpHostName      string                       `json:"derp_hostname,omitempty"`
	DerpIPv4          string                       `json:"derp_ipv4"`
	DerpPort          int                          `json:"derp_port"`
	StunAddr          string                       `json:"stun_addr"`
	AuthKey           string                       `json:"auth_key"`
	Domain            string                       `json:"domain"`
	EventsLog         string                       `json:"events_log"`
	DNS               *dnsConfigSpec               `json:"dns,omitempty"`
	NodeRoutes        map[string][]string          `json:"node_routes,omitempty"`
	SuggestExitNodes  []string                     `json:"suggest_exit_nodes,omitempty"`
	NodePeerAPIPorts  map[string]uint16            `json:"node_peerapi_ports,omitempty"`
	NodeExitDNS       map[string][]dnsResolverSpec `json:"node_exit_dns,omitempty"`
	NodeWireGuardOnly   map[string]bool              `json:"node_wireguard_only,omitempty"`
	NodeCap             map[string]int               `json:"node_cap,omitempty"`
	PreferredEndpointIP string                       `json:"preferred_endpoint_ip,omitempty"`
}

type dnsResolverSpec struct {
	Addr            string `json:"addr"`
	UseWithExitNode bool   `json:"use_with_exit_node,omitempty"`
}

type dnsExtraSpec struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

type dnsConfigSpec struct {
	MagicDNS          bool                         `json:"magic_dns"`
	Resolvers         []dnsResolverSpec            `json:"resolvers,omitempty"`
	FallbackResolvers []dnsResolverSpec            `json:"fallback_resolvers,omitempty"`
	Routes            map[string][]dnsResolverSpec `json:"routes,omitempty"`
	Domains           []string                     `json:"domains,omitempty"`
	ExtraRecords      []dnsExtraSpec               `json:"extra_records,omitempty"`
}

type controlNode struct {
	id         tailcfg.NodeID
	stableID   tailcfg.StableNodeID
	machineKey key.MachinePublic
	nodeKey    key.NodePublic
	discoKey   key.DiscoPublic
	hostname   string
	ephemeral  bool
	ipv4       netip.Addr
	ipv6       netip.Addr
	endpoints  []netip.AddrPort
	hostinfo   tailcfg.Hostinfo
	homeDERP   int
	online     bool
	notify     chan struct{}
}

type derpClient struct {
	pub key.NodePublic
	bw  *bufio.Writer
	mu  sync.Mutex
}

type controlServer struct {
	cfg        controlConfig
	controlKey key.MachinePrivate
	legacyKey  key.MachinePrivate
	derpKey    key.NodePrivate

	mu       sync.Mutex
	nextID   int64
	nodes    map[key.NodePublic]*controlNode
	byHost   map[string]key.NodePublic
	derpMu   sync.Mutex
	derpConn map[key.NodePublic]*derpClient
	eventMu  sync.Mutex
}

func (s *controlServer) logEvent(v any) {
	if s.cfg.EventsLog == "" {
		return
	}
	line, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	f, err := os.OpenFile(s.cfg.EventsLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (s *controlServer) buildDERPMap() *tailcfg.DERPMap {
	stunPort := -1
	if s.cfg.StunAddr != "" {
		if ap, err := netip.ParseAddrPort(s.cfg.StunAddr); err == nil {
			stunPort = int(ap.Port())
		}
	}
	derpHost := s.cfg.DerpHostName
	if derpHost == "" {
		derpHost = s.cfg.DerpIPv4
	}
	return &tailcfg.DERPMap{
		Regions: map[int]*tailcfg.DERPRegion{
			901: {
				RegionID:   901,
				RegionCode: "local",
				RegionName: "Offline Parity DERP",
				Nodes: []*tailcfg.DERPNode{{
					Name:     "901a",
					RegionID: 901,
					HostName: derpHost,
					IPv4:     s.cfg.DerpIPv4,
					DERPPort: s.cfg.DerpPort,
					STUNPort: stunPort,
				}},
			},
		},
	}
}

func convertResolvers(specs []dnsResolverSpec) []*dnstype.Resolver {
	out := make([]*dnstype.Resolver, 0, len(specs))
	for _, r := range specs {
		out = append(out, &dnstype.Resolver{
			Addr:            r.Addr,
			UseWithExitNode: r.UseWithExitNode,
		})
	}
	return out
}

func (s *controlServer) buildDNSConfig() *tailcfg.DNSConfig {
	spec := s.cfg.DNS
	if spec == nil {
		return &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{s.cfg.Domain},
		}
	}
	cfg := &tailcfg.DNSConfig{
		Proxied:           spec.MagicDNS,
		Resolvers:         convertResolvers(spec.Resolvers),
		FallbackResolvers: convertResolvers(spec.FallbackResolvers),
		Domains:           append([]string(nil), spec.Domains...),
	}
	if spec.Routes != nil {
		cfg.Routes = make(map[string][]*dnstype.Resolver, len(spec.Routes))
		for k, v := range spec.Routes {
			if v == nil {
				cfg.Routes[k] = []*dnstype.Resolver{}
			} else {
				cfg.Routes[k] = convertResolvers(v)
			}
		}
	}
	for _, rec := range spec.ExtraRecords {
		cfg.ExtraRecords = append(cfg.ExtraRecords, tailcfg.DNSRecord{
			Name:  rec.Name,
			Type:  rec.Type,
			Value: rec.Value,
		})
	}
	return cfg
}

func (s *controlServer) toTailcfgNodeLocked(n *controlNode, self bool, forceWireGuardOnly bool) *tailcfg.Node {
	addrs := []netip.Prefix{
		netip.PrefixFrom(n.ipv4, 32),
		netip.PrefixFrom(n.ipv6, 128),
	}
	allowed := append([]netip.Prefix(nil), addrs...)
	var primary []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	for _, p := range addrs {
		seen[p] = true
	}
	addRoute := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			allowed = append(allowed, p)
			primary = append(primary, p)
		}
	}
	for _, p := range n.hostinfo.RoutableIPs {
		addRoute(p)
	}
	for _, raw := range s.cfg.NodeRoutes[n.hostname] {
		if p, err := netip.ParsePrefix(raw); err == nil {
			addRoute(p)
		}
	}

	hi := n.hostinfo
	hi.Hostname = n.hostname
	if s.cfg.NodeWireGuardOnly[n.hostname] {
		filtered := hi.Services[:0]
		for _, svc := range hi.Services {
			if svc.Proto != tailcfg.PeerAPI4 && svc.Proto != tailcfg.PeerAPI6 && svc.Proto != tailcfg.PeerAPIDNS {
				filtered = append(filtered, svc)
			}
		}
		hi.Services = filtered
	} else if port, ok := s.cfg.NodePeerAPIPorts[n.hostname]; ok {
		filtered := make([]tailcfg.Service, 0, len(hi.Services)+2)
		for _, svc := range hi.Services {
			if svc.Proto != tailcfg.PeerAPI4 && svc.Proto != tailcfg.PeerAPI6 && svc.Proto != tailcfg.PeerAPIDNS {
				filtered = append(filtered, svc)
			}
		}
		if port > 0 {
			filtered = append(filtered,
				tailcfg.Service{Proto: tailcfg.PeerAPI4, Port: port},
				tailcfg.Service{Proto: tailcfg.PeerAPIDNS, Port: 1},
			)
		}
		hi.Services = filtered
	}

	capMap := tailcfg.NodeCapMap{
		tailcfg.NodeAttrMagicDNSPeerAAAA: nil,
		tailcfg.NodeAttrAutoExitNode:     nil,
	}
	for _, name := range s.cfg.SuggestExitNodes {
		if strings.EqualFold(name, n.hostname) {
			capMap[tailcfg.NodeAttrSuggestExitNode] = nil
		}
	}
	online := n.online
	capVer := tailcfg.CapabilityVersion(120)
	if v, ok := s.cfg.NodeCap[n.hostname]; ok {
		capVer = tailcfg.CapabilityVersion(v)
	}
	home := n.homeDERP
	if home == 0 {
		home = 901
	}
	name := n.hostname + "." + strings.TrimSuffix(s.cfg.Domain, ".") + "."
	node := &tailcfg.Node{
		ID:                n.id,
		StableID:          n.stableID,
		Name:              name,
		User:              1,
		Key:               n.nodeKey,
		Machine:           n.machineKey,
		DiscoKey:          n.discoKey,
		Addresses:         addrs,
		AllowedIPs:        allowed,
		PrimaryRoutes:     primary,
		Endpoints:         append([]netip.AddrPort(nil), n.endpoints...),
		HomeDERP:          home,
		LegacyDERPString:  fmt.Sprintf("127.3.3.40:%d", home),
		Hostinfo:          hi.View(),
		Created:           time.Now().UTC().Add(-time.Minute),
		Cap:               capVer,
		Online:            &online,
		MachineAuthorized: true,
		CapMap:            capMap,
	}
	if !self && (s.cfg.NodeWireGuardOnly[n.hostname] || forceWireGuardOnly) {
		node.IsWireGuardOnly = true
		node.Cap = 0
		if s.cfg.PreferredEndpointIP != "" {
			if pref, err := netip.ParseAddr(s.cfg.PreferredEndpointIP); err == nil {
				var filtered []netip.AddrPort
				for _, ep := range node.Endpoints {
					if ep.Addr().Unmap() == pref.Unmap() {
						filtered = append(filtered, ep)
					}
				}
				if len(filtered) > 0 {
					node.Endpoints = filtered
				}
			}
		}
	}
	if resolvers, ok := s.cfg.NodeExitDNS[n.hostname]; ok {
		node.ExitNodeDNSResolvers = convertResolvers(resolvers)
	}
	return node
}

func (s *controlServer) buildMapResponseLocked(self *controlNode) *tailcfg.MapResponse {
	selfWGOnly := s.cfg.NodeWireGuardOnly[self.hostname]
	peers := make([]*tailcfg.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		if n.nodeKey == self.nodeKey {
			continue
		}
		peers = append(peers, s.toTailcfgNodeLocked(n, false, selfWGOnly))
	}
	return &tailcfg.MapResponse{
		Node:      s.toTailcfgNodeLocked(self, true, false),
		Peers:     peers,
		DERPMap:   s.buildDERPMap(),
		DNSConfig: s.buildDNSConfig(),
		Domain:    strings.TrimSuffix(s.cfg.Domain, "."),
		PacketFilter: []tailcfg.FilterRule{{
			SrcIPs: []string{"*"},
			DstPorts: []tailcfg.NetPortRange{{
				IP:    "*",
				Ports: tailcfg.PortRange{First: 0, Last: 65535},
			}},
		}},
		UserProfiles: []tailcfg.UserProfile{{
			ID:          1,
			LoginName:   "replay@mahoro.test",
			DisplayName: "Mahoro Replay",
		}},
	}
}

func (s *controlServer) broadcastLocked() {
	for _, n := range s.nodes {
		select {
		case n.notify <- struct{}{}:
		default:
		}
	}
}

func (s *controlServer) serveNoiseHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/machine/register":
		s.handleRegister(w, r)
	case "/machine/map":
		s.handleMap(w, r)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (s *controlServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req tailcfg.RegisterRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	node, exists := s.nodes[req.NodeKey]
	if !exists && s.cfg.AuthKey != "" && (req.Auth == nil || req.Auth.AuthKey != s.cfg.AuthKey) {
		s.mu.Unlock()
		resp := tailcfg.RegisterResponse{Error: "invalid auth key"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	if exists && s.cfg.AuthKey != "" && req.Auth != nil && req.Auth.AuthKey != "" && req.Auth.AuthKey != s.cfg.AuthKey {
		s.mu.Unlock()
		resp := tailcfg.RegisterResponse{Error: "invalid auth key"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	hostname := "node"
	if req.Hostinfo != nil && req.Hostinfo.Hostname != "" {
		hostname = req.Hostinfo.Hostname
	}
	if !exists {
		if oldKey, ok := s.byHost[hostname]; ok && oldKey != req.NodeKey {
			if old, ok := s.nodes[oldKey]; ok {
				delete(s.nodes, oldKey)
				node = old
				node.nodeKey = req.NodeKey
				exists = true
			}
		}
	}
	if !exists {
		s.nextID++
		idx := s.nextID
		v4 := netip.AddrFrom4([4]byte{100, 66, 77, byte(idx)})
		v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0:84::%x", idx))
		node = &controlNode{
			id:       tailcfg.NodeID(idx),
			stableID: tailcfg.StableNodeID(fmt.Sprintf("node-%d", idx)),
			ipv4:     v4,
			ipv6:     v6,
			homeDERP: 901,
			online:   true,
			notify:   make(chan struct{}, 1),
		}
	}
	node.nodeKey = req.NodeKey
	node.hostname = hostname
	node.ephemeral = req.Ephemeral
	node.online = true
	if req.Hostinfo != nil {
		node.hostinfo = *req.Hostinfo
	}
	s.nodes[req.NodeKey] = node
	s.byHost[hostname] = req.NodeKey
	s.broadcastLocked()
	ipv4 := node.ipv4.String()
	ipv6 := node.ipv6.String()
	s.mu.Unlock()

	s.logEvent(map[string]any{
		"event":     "register",
		"hostname":  hostname,
		"ephemeral": req.Ephemeral,
		"ipv4":      ipv4,
		"ipv6":      ipv6,
	})

	resp := tailcfg.RegisterResponse{
		User: tailcfg.User{
			ID:          1,
			DisplayName: "Mahoro Replay",
		},
		Login: tailcfg.Login{
			ID:          1,
			LoginName:   "replay@mahoro.test",
			DisplayName: "Mahoro Replay",
		},
		MachineAuthorized: true,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeMapFrame(w io.Writer, flusher http.Flusher, compress string, resp *tailcfg.MapResponse) error {
	payload, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if compress == "zstd" {
		payload = zstdframe.AppendEncode(nil, payload)
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

func (s *controlServer) handleMap(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req tailcfg.MapRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	node, ok := s.nodes[req.NodeKey]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	if !req.DiscoKey.IsZero() {
		node.discoKey = req.DiscoKey
	}
	if req.Endpoints != nil {
		node.endpoints = append([]netip.AddrPort(nil), req.Endpoints...)
	}
	if req.Hostinfo != nil {
		if req.Hostinfo.Hostname != "" {
			node.hostname = req.Hostinfo.Hostname
		}
		node.hostinfo = *req.Hostinfo
		if req.Hostinfo.NetInfo != nil && req.Hostinfo.NetInfo.PreferredDERP != 0 {
			node.homeDERP = req.Hostinfo.NetInfo.PreferredDERP
		}
	}
	node.online = true
	s.broadcastLocked()
	initial := s.buildMapResponseLocked(node)
	notify := node.notify
	s.mu.Unlock()

	if !req.Stream {
		if req.OmitPeers {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = writeMapFrame(w, nil, req.Compress, initial)
		return
	}

	flusher, _ := w.(http.Flusher)
	w.WriteHeader(http.StatusOK)
	if err := writeMapFrame(w, flusher, req.Compress, initial); err != nil {
		return
	}

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-notify:
			s.mu.Lock()
			update := s.buildMapResponseLocked(node)
			s.mu.Unlock()
			if err := writeMapFrame(w, flusher, req.Compress, update); err != nil {
				return
			}
		case <-keepalive.C:
			if err := writeMapFrame(w, flusher, req.Compress, &tailcfg.MapResponse{KeepAlive: true}); err != nil {
				return
			}
		}
	}
}

func (s *controlServer) handleOuterHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/health":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	case "/key":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"publicKey":       s.controlKey.Public().String(),
			"legacyPublicKey": s.legacyKey.Public().String(),
		})
	case "/derp/latency-check":
		w.WriteHeader(http.StatusOK)
	case "/ts2021":
		s.handleTS2021(w, r)
	case "/derp":
		s.handleDERP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *controlServer) handleTS2021(w http.ResponseWriter, r *http.Request) {
	var initMsg []byte
	if hdr := r.Header.Get("X-Tailscale-Handshake"); hdr != "" {
		decoded, err := base64.StdEncoding.DecodeString(hdr)
		if err != nil {
			http.Error(w, "invalid handshake header", http.StatusBadRequest)
			return
		}
		initMsg = decoded
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}
	noiseConn, err := controlbase.Server(r.Context(), conn, s.controlKey, initMsg)
	if err != nil {
		log.Printf("ts2021 handshake error: %v", err)
		return
	}
	defer noiseConn.Close()
	h2 := &http2.Server{}
	h2.ServeConn(noiseConn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(s.serveNoiseHTTP),
	})
}

func (s *controlServer) handleDERP(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}

	// Send FrameServerKey: Magic (8B) + server pubkey (32B).
	keyBuf := make([]byte, 0, len(derp.Magic)+derp.KeyLen)
	keyBuf = append(keyBuf, derp.Magic...)
	keyBuf = s.derpKey.Public().AppendTo(keyBuf)
	if err := derp.WriteFrame(brw.Writer, derp.FrameServerKey, keyBuf); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}

	// Read FrameClientInfo: client pubkey (32B) + sealed JSON.
	ft, flen, err := derp.ReadFrameHeader(brw.Reader)
	if err != nil || ft != derp.FrameClientInfo || flen < derp.KeyLen || flen > derp.MaxInfoLen+derp.KeyLen {
		return
	}
	infoPayload := make([]byte, flen)
	if _, err := io.ReadFull(brw.Reader, infoPayload); err != nil {
		return
	}
	clientPub := key.NodePublicFromRaw32(mem.B(infoPayload[:derp.KeyLen]))
	if _, ok := s.derpKey.OpenFrom(clientPub, infoPayload[derp.KeyLen:]); !ok {
		return
	}

	// Send FrameServerInfo: sealed {"version": 2}.
	serverInfoJSON, _ := json.Marshal(derp.ServerInfo{Version: derp.ProtocolVersion})
	sealed := s.derpKey.SealTo(clientPub, serverInfoJSON)
	if err := derp.WriteFrame(brw.Writer, derp.FrameServerInfo, sealed); err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}

	client := &derpClient{pub: clientPub, bw: brw.Writer}
	s.derpMu.Lock()
	s.derpConn[clientPub] = client
	s.derpMu.Unlock()
	defer func() {
		s.derpMu.Lock()
		if s.derpConn[clientPub] == client {
			delete(s.derpConn, clientPub)
		}
		s.derpMu.Unlock()
	}()

	buf := make([]byte, derp.MaxPacketSize+derp.KeyLen+64)
	for {
		ft, flen, err := derp.ReadFrameHeader(brw.Reader)
		if err != nil {
			return
		}
		if int(flen) > len(buf) {
			return
		}
		frame := buf[:flen]
		if _, err := io.ReadFull(brw.Reader, frame); err != nil {
			return
		}
		switch ft {
		case derp.FrameSendPacket:
			if len(frame) < derp.KeyLen {
				continue
			}
			dstPub := key.NodePublicFromRaw32(mem.B(frame[:derp.KeyLen]))
			pkt := frame[derp.KeyLen:]
			s.derpMu.Lock()
			dst := s.derpConn[dstPub]
			s.derpMu.Unlock()
			if dst == nil {
				gone := make([]byte, 0, derp.KeyLen+1)
				gone = dstPub.AppendTo(gone)
				gone = append(gone, byte(derp.PeerGoneReasonNotHere))
				client.mu.Lock()
				_ = derp.WriteFrame(client.bw, derp.FramePeerGone, gone)
				_ = client.bw.Flush()
				client.mu.Unlock()
				continue
			}
			out := make([]byte, 0, derp.KeyLen+len(pkt))
			out = clientPub.AppendTo(out)
			out = append(out, pkt...)
			dst.mu.Lock()
			_ = derp.WriteFrame(dst.bw, derp.FrameRecvPacket, out)
			_ = dst.bw.Flush()
			dst.mu.Unlock()
		case derp.FramePing:
			client.mu.Lock()
			_ = derp.WriteFrame(client.bw, derp.FramePong, frame)
			_ = client.bw.Flush()
			client.mu.Unlock()
		case derp.FrameKeepAlive, derp.FrameNotePreferred, derp.FramePong:
		}
	}
}

func runSTUN(addr string) error {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return err
	}
	go func() {
		defer pc.Close()
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			txID, err := stun.ParseBindingRequest(buf[:n])
			if err != nil {
				continue
			}
			udpAddr, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := udpAddr.AddrPort()
			resp := stun.Response(txID, ap)
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return nil
}

func runControl(configPath string) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg controlConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatal(err)
	}
	var tlsCert *tls.Certificate
	if cfg.Cert != "" && cfg.Key != "" {
		loaded, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			log.Fatal(err)
		}
		tlsCert = &loaded
	}
	if !cfg.PlainHTTP && tlsCert == nil {
		log.Fatal("TLS cert/key required when plain_http is false")
	}
	if cfg.StunAddr != "" {
		if err := runSTUN(cfg.StunAddr); err != nil {
			log.Fatal(err)
		}
	}
	srv := &controlServer{
		cfg:        cfg,
		controlKey: key.NewMachine(),
		legacyKey:  key.NewMachine(),
		derpKey:    key.NewNode(),
		nodes:      make(map[key.NodePublic]*controlNode),
		byHost:     make(map[string]key.NodePublic),
		derpConn:   make(map[key.NodePublic]*derpClient),
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	derpPort := cfg.DerpPort
	if cfg.DerpListen != "" {
		if tlsCert == nil {
			log.Fatal("TLS cert/key required when derp_listen is set")
		}
		derpLn, err := net.Listen("tcp", cfg.DerpListen)
		if err != nil {
			log.Fatal(err)
		}
		derpPort = derpLn.Addr().(*net.TCPAddr).Port
		srv.cfg.DerpPort = derpPort
		derpTLS := tls.NewListener(derpLn, &tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			NextProtos:   []string{"http/1.1"},
		})
		derpHTTP := &http.Server{
			Handler:      http.HandlerFunc(srv.handleOuterHTTP),
			TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		}
		go func() {
			log.Fatal(derpHTTP.Serve(derpTLS))
		}()
	} else if derpPort == 0 {
		derpPort = ln.Addr().(*net.TCPAddr).Port
		srv.cfg.DerpPort = derpPort
	}
	httpSrv := &http.Server{
		Handler:      http.HandlerFunc(srv.handleOuterHTTP),
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}
	serveLn := ln
	if !cfg.PlainHTTP {
		serveLn = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			NextProtos:   []string{"http/1.1"},
		})
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"ready":     true,
		"addr":      ln.Addr().String(),
		"port":      ln.Addr().(*net.TCPAddr).Port,
		"derp_port": derpPort,
	})
	log.Fatal(httpSrv.Serve(serveLn))
}

func parsePrefixes(raw string) []netip.Prefix {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, netip.MustParsePrefix(part))
	}
	return out
}

func answerTestDNS(hostname string, q dns.Question) *dns.Msg {
	resp := new(dns.Msg)
	resp.Response = true
	resp.RecursionAvailable = true
	resp.Question = []dns.Question{q}
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 30}
	name := strings.ToLower(q.Name)
	switch {
	case strings.HasPrefix(name, "sub.") && q.Qtype == dns.TypeA:
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(10, 90, 0, 10)}}
	case strings.HasPrefix(name, "sub.") && q.Qtype == dns.TypeAAAA:
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("fd42:90::10")}}
	case strings.HasPrefix(name, "ext.") && q.Qtype == dns.TypeA:
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 10)}}
	case strings.HasPrefix(name, "ext.") && q.Qtype == dns.TypeAAAA:
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8:90::10")}}
	case strings.HasPrefix(name, "keep.") && q.Qtype == dns.TypeA:
		if hostname == "router" {
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 21)}}
		} else {
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 22)}}
		}
	case strings.HasPrefix(name, "drop.") && q.Qtype == dns.TypeA:
		if hostname == "router" {
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 31)}}
		} else {
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 32)}}
		}
	case strings.HasPrefix(name, "wgexit.") && q.Qtype == dns.TypeA:
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(198, 51, 100, 41)}}
	case strings.HasPrefix(name, "missing."):
		resp.Rcode = dns.RcodeNameError
	default:
		if q.Qtype == dns.TypeTXT {
			resp.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{hostname}}}
		} else {
			resp.Rcode = dns.RcodeNameError
		}
	}
	return resp
}

func runPeer(stateDir, controlURL, hostname, authKey, advertiseRaw, echoRaw, subnetDNSRaw string, exitDohPort int, peerDNS bool, caFile string) {
	envknob.SetNoLogsNoSupport()
	var extraRoots *x509.CertPool
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatalf("read ca %s: %v", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			log.Fatalf("no valid PEM certificates in %s", caFile)
		}
		extraRoots = pool
	}
	server := &tsnet.Server{
		Dir:          stateDir,
		ControlURL:   controlURL,
		Hostname:     hostname,
		AuthKey:      authKey,
		ExtraRootCAs: extraRoots,
		Logf:         func(string, ...any) {},
	}
	defer server.Close()

	advertise := parsePrefixes(advertiseRaw)
	echoPrefixes := parsePrefixes(echoRaw)
	var subnetDNSAddrs []netip.AddrPort
	for _, raw := range strings.Split(subnetDNSRaw, ",") {
		raw = strings.TrimSpace(raw)
		if raw != "" {
			subnetDNSAddrs = append(subnetDNSAddrs, netip.MustParseAddrPort(raw))
		}
	}

	isSubnetDNS := func(dst netip.AddrPort) bool {
		for _, a := range subnetDNSAddrs {
			if a == dst {
				return true
			}
		}
		return false
	}
	matchesEcho := func(addr netip.Addr) bool {
		for _, p := range echoPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}

	server.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if isSubnetDNS(dst) {
			return func(c net.Conn) {
				defer c.Close()
				for {
					var n uint16
					if err := binary.Read(c, binary.BigEndian, &n); err != nil {
						return
					}
					wire := make([]byte, n)
					if _, err := io.ReadFull(c, wire); err != nil {
						return
					}
					var req dns.Msg
					if err := req.Unpack(wire); err != nil || len(req.Question) != 1 {
						return
					}
					fmt.Fprintf(os.Stderr, "{\"event\":\"subnet_dns\",\"peer\":%q,\"proto\":\"tcp\",\"dst\":%q,\"name\":%q}\n", hostname, dst.String(), req.Question[0].Name)
					resp := answerTestDNS(hostname, req.Question[0])
					resp.Id = req.Id
					resp.RecursionDesired = req.RecursionDesired
					out, err := resp.Pack()
					if err != nil {
						return
					}
					_ = binary.Write(c, binary.BigEndian, uint16(len(out)))
					_, _ = c.Write(out)
				}
			}, true
		}
		if matchesEcho(dst.Addr()) {
			return func(c net.Conn) {
				defer c.Close()
				fmt.Fprintf(os.Stderr, "{\"event\":\"flow\",\"peer\":%q,\"proto\":\"tcp\",\"dst\":%q}\n", hostname, dst.String())
				_, _ = io.Copy(c, c)
			}, true
		}
		return nil, false
	})

	server.RegisterFallbackUDPHandler(func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		if isSubnetDNS(dst) {
			return func(c nettype.ConnPacketConn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, from, err := c.ReadFrom(buf)
					if err != nil {
						return
					}
					var req dns.Msg
					if err := req.Unpack(buf[:n]); err != nil || len(req.Question) != 1 {
						continue
					}
					fmt.Fprintf(os.Stderr, "{\"event\":\"subnet_dns\",\"peer\":%q,\"proto\":\"udp\",\"dst\":%q,\"name\":%q}\n", hostname, dst.String(), req.Question[0].Name)
					resp := answerTestDNS(hostname, req.Question[0])
					resp.Id = req.Id
					resp.RecursionDesired = req.RecursionDesired
					out, err := resp.Pack()
					if err == nil {
						_, _ = c.WriteTo(out, from)
					}
				}
			}, true
		}
		if matchesEcho(dst.Addr()) {
			return func(c nettype.ConnPacketConn) {
				defer c.Close()
				buf := make([]byte, 65536)
				for {
					n, from, err := c.ReadFrom(buf)
					if err != nil {
						return
					}
					fmt.Fprintf(os.Stderr, "{\"event\":\"flow\",\"peer\":%q,\"proto\":\"udp\",\"dst\":%q}\n", hostname, dst.String())
					_, _ = c.WriteTo(buf[:n], from)
				}
			}, true
		}
		return nil, false
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := server.Up(ctx); err != nil {
		log.Fatal(err)
	}
	if len(advertise) > 0 {
		lc, err := server.LocalClient()
		if err != nil {
			log.Fatal(err)
		}
		mp := &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{
				AdvertiseRoutes: advertise,
			},
			AdvertiseRoutesSet: true,
		}
		if _, err := lc.EditPrefs(ctx, mp); err != nil {
			log.Fatal(err)
		}
	}

	v4, v6 := server.TailscaleIPs()
	tcpLn, err := server.Listen("tcp", ":0")
	if err != nil {
		log.Fatal(err)
	}
	defer tcpLn.Close()
	udp4, err := server.ListenPacket("udp", net.JoinHostPort(v4.String(), "0"))
	if err != nil {
		log.Fatal(err)
	}
	defer udp4.Close()
	udp6, err := server.ListenPacket("udp", net.JoinHostPort(v6.String(), "0"))
	if err != nil {
		log.Fatal(err)
	}
	defer udp6.Close()

	if peerDNS {
		dnsAddr := net.JoinHostPort(v4.String(), "53")
		dnsUDP, err := server.ListenPacket("udp", dnsAddr)
		if err != nil {
			log.Fatal(err)
		}
		defer dnsUDP.Close()
		dnsTCP, err := server.Listen("tcp", dnsAddr)
		if err != nil {
			log.Fatal(err)
		}
		defer dnsTCP.Close()
		go func() {
			buf := make([]byte, 4096)
			for {
				n, from, err := dnsUDP.ReadFrom(buf)
				if err != nil {
					return
				}
				var req dns.Msg
				if err := req.Unpack(buf[:n]); err != nil || len(req.Question) != 1 {
					continue
				}
				fmt.Fprintf(os.Stderr, "{\"event\":\"peer_dns\",\"peer\":%q,\"proto\":\"udp\",\"name\":%q}\n", hostname, req.Question[0].Name)
				resp := answerTestDNS(hostname, req.Question[0])
				resp.Id = req.Id
				resp.RecursionDesired = req.RecursionDesired
				if out, err := resp.Pack(); err == nil {
					_, _ = dnsUDP.WriteTo(out, from)
				}
			}
		}()
		go func() {
			for {
				c, err := dnsTCP.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					for {
						var n uint16
						if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
							return
						}
						wire := make([]byte, n)
						if _, err := io.ReadFull(conn, wire); err != nil {
							return
						}
						var req dns.Msg
						if err := req.Unpack(wire); err != nil || len(req.Question) != 1 {
							return
						}
						fmt.Fprintf(os.Stderr, "{\"event\":\"peer_dns\",\"peer\":%q,\"proto\":\"tcp\",\"name\":%q}\n", hostname, req.Question[0].Name)
						resp := answerTestDNS(hostname, req.Question[0])
						resp.Id = req.Id
						resp.RecursionDesired = req.RecursionDesired
						out, err := resp.Pack()
						if err != nil {
							return
						}
						_ = binary.Write(conn, binary.BigEndian, uint16(len(out)))
						_, _ = conn.Write(out)
					}
				}(c)
			}
		}()
	}

	if exitDohPort > 0 {
		dohLn, err := server.Listen("tcp", fmt.Sprintf(":%d", exitDohPort))
		if err != nil {
			log.Fatal(err)
		}
		defer dohLn.Close()
		go func() {
			_ = http.Serve(dohLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var wire []byte
				if r.Method == http.MethodGet {
					wire, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
				} else {
					wire, _ = io.ReadAll(io.LimitReader(r.Body, 65536))
				}
				var req dns.Msg
				if err := req.Unpack(wire); err != nil || len(req.Question) != 1 {
					http.Error(w, "bad dns", http.StatusBadRequest)
					return
				}
				q := req.Question[0]
				fmt.Fprintf(os.Stderr, "{\"event\":\"exit_doh\",\"peer\":%q,\"path\":%q,\"name\":%q,\"qtype\":%d}\n", hostname, r.URL.Path, q.Name, q.Qtype)
				resp := answerTestDNS(hostname, q)
				resp.Id = req.Id
				resp.RecursionDesired = req.RecursionDesired
				out, err := resp.Pack()
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(out)
			}))
		}()
	}

	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
		"host": hostname,
		"ipv4": v4.String(),
		"ipv6": v6.String(),
		"tcp":  tcpLn.Addr().String(),
		"udp":  udp4.LocalAddr().String(),
		"udp6": udp6.LocalAddr().String(),
	})

	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				fmt.Fprintf(os.Stderr, "{\"event\":\"peer_tcp\",\"peer\":%q}\n", hostname)
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	echoUDP := func(pc net.PacketConn) {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}
	go echoUDP(udp6)
	echoUDP(udp4)
}

func main() {
	mode := flag.String("mode", "control", "control or peer")
	cfgPath := flag.String("config", "", "control JSON config")
	stateDir := flag.String("state", "", "peer state dir")
	controlURL := flag.String("control", "", "control URL")
	hostname := flag.String("hostname", "", "peer hostname")
	authKey := flag.String("auth-key", "", "auth key")
	advertise := flag.String("advertise-routes", "", "comma-separated routes to advertise")
	echo := flag.String("echo-prefixes", "", "comma-separated prefixes to echo via fallback")
	subnetDNS := flag.String("subnet-dns", "", "comma-separated ip:port addresses for subnet DNS")
	exitDohPort := flag.Int("exit-doh-port", 0, "optional HTTP DoH port for exit node DNS")
	peerDNS := flag.Bool("peer-dns", false, "serve UDP/TCP DNS on peer IPv4 port 53")
	caFile := flag.String("ca", "", "optional PEM CA file for peer TLS trust")
	flag.Parse()

	switch *mode {
	case "control":
		runControl(*cfgPath)
	case "peer":
		runPeer(*stateDir, *controlURL, *hostname, *authKey, *advertise, *echo, *subnetDNS, *exitDohPort, *peerDNS, *caFile)
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}
}

var _ = bytes.NewReader
