// A local pinned Go OpenVPN peer with an in-memory dual-stack IP echo target.
// Run with the client transport (tcp or udp), optionally followed by dns,
// dns-default-port, dns-http, mtu-v4, mtu-dual-stack, or cipher-list and a JSON cipher profile.
// The first stdout line is JSON.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/transport/openvpn"
	"github.com/metacubex/mipstack"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	mtls "github.com/metacubex/tls"
	"github.com/miekg/dns"
)

const (
	user     = "local-openvpn-fixture"
	password = "local-fixture-password"
	peerID   = 42
	dnsHost  = "openvpn.fixture"
)

type echo struct {
	IP  string `json:"ip"`
	TCP int    `json:"tcp"`
	UDP int    `json:"udp"`
}

type cipherCase struct {
	Offered  []string `json:"offered"`
	Fallback string   `json:"fallback"`
	Pushed   []string `json:"pushed"`
	Legacy   string   `json:"legacy"`
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 4 || (os.Args[1] != "tcp" && os.Args[1] != "udp") {
		log.Fatal("expected tcp or udp, optionally followed by a fixture profile")
	}
	profile := ""
	var cipherProfile cipherCase
	if len(os.Args) >= 3 {
		profile = os.Args[2]
		switch {
		case len(os.Args) == 4 && profile == "cipher-list":
			check(json.Unmarshal([]byte(os.Args[3]), &cipherProfile))
		case len(os.Args) == 3 && (profile == "dns" || profile == "dns-default-port" ||
			profile == "dns-http" || profile == "mtu-v4" || profile == "mtu-dual-stack"):
		default:
			log.Fatal("unknown OpenVPN fixture profile")
		}
	}
	traceMTU := profile == "mtu-v4" || profile == "mtu-dual-stack"
	ctx := context.Background()
	transport := os.Args[1]
	cipher := openvpn.CipherAES128GCM
	if transport == "udp" {
		cipher = openvpn.CipherAES256CBC
	}
	v4 := netip.MustParsePrefix("10.42.9.1/24")
	v6 := netip.MustParsePrefix("fd42:9::1/64")
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{v4, v6}})
	check(err)
	defer stack.Close()
	check(stack.Start())
	targets := []echo{serveEcho(ctx, stack, v4.Addr()), serveEcho(ctx, stack, v6.Addr())}
	cert, ca := certificate()
	var resolver, dot, doh, doq, h3, plainDoH int
	if profile == "dns" || profile == "dns-default-port" {
		port := uint16(15353)
		if profile == "dns-default-port" {
			port = 53
		}
		resolver, dot = serveDNS(ctx, stack, v4.Addr(), v6.Addr(), cert, port)
	}
	if profile == "dns" {
		dnsCert := mtls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}
		doh = serveDoH(ctx, stack, v4.Addr(), v6.Addr(), dnsCert)
		doq = serveDoQ(ctx, stack, v4.Addr(), v6.Addr(), dnsCert)
		h3 = serveDoH3(ctx, stack, v4.Addr(), v6.Addr(), dnsCert)
	}
	if profile == "dns-http" {
		servePlainDoH(ctx, stack, v4.Addr(), v6.Addr(), 80, "/")
		plainDoH = servePlainDoH(ctx, stack, v4.Addr(), v6.Addr(), 0, "/private/dns-query")
	}
	var packets openvpn.PacketIO
	publish := func(port int) {
		check(json.NewEncoder(os.Stdout).Encode(map[string]any{
			"port": port, "ca": string(ca), "targets": targets, "cipher": cipher,
			"dns": resolver, "dot": dot, "doh": doh, "doq": doq, "h3": h3, "plain_doh": plainDoH,
		}))
	}
	if transport == "tcp" {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		defer listener.Close()
		publish(listener.Addr().(*net.TCPAddr).Port)
		conn, err := listener.Accept()
		check(err)
		packets = openvpn.NewTCPPacketIO(conn)
	} else {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		check(err)
		publish(socket.LocalAddr().(*net.UDPAddr).Port)
		datagram := make([]byte, 65536)
		count, addr, err := socket.ReadFromUDP(datagram)
		check(err)
		packets = &udpPackets{socket: socket, peer: addr, first: datagram[:count]}
	}
	defer packets.Close()
	first, err := packets.ReadPacket()
	check(err)
	reset, _, _, err := openvpn.DecodeControlPacket(nil, first)
	check(err)
	if reset.Opcode != openvpn.PControlHardResetClientV2 || reset.KeyID != 0 || reset.MessageID != 0 {
		log.Fatal("expected the normal initial client reset")
	}
	client := reset.LocalSession
	server, err := openvpn.NewSessionID()
	check(err)
	mux := openvpn.NewPacketMux(&prefixedPackets{PacketIO: packets, first: first})
	go mux.Run()
	defer mux.Close()
	control := openvpn.NewControlChannel(mux, nil, server)
	control.SetRemoteSessionID(client)
	_, err = control.Read(ctx)
	check(err)
	_, err = control.Send(ctx, openvpn.PControlHardResetServerV2, nil)
	check(err)
	stream := tls.Server(openvpn.NewControlConn(control), &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	})
	check(stream.Handshake())
	if stream.ConnectionState().ServerName != "" {
		log.Fatal("OpenVPN client sent an unexpected TLS server name")
	}
	peerInfo := openvpn.InstallScriptPeerInfo(cipher, cipherProfile.Offered, "", nil)
	primary := cipher
	if len(cipherProfile.Offered) != 0 {
		_, names, _ := strings.Cut(peerInfo, "IV_CIPHERS=")
		names, _, _ = strings.Cut(names, "\n")
		primary, _, _ = strings.Cut(names, ":")
	}
	options := openvpn.InstallScriptOptionsString(transport, primary, openvpn.AuthSHA256, "")
	sources := keyExchange(stream, options, peerInfo)
	addresses := "ifconfig 10.42.9.2 255.255.255.0"
	if profile != "mtu-v4" {
		addresses += ",ifconfig-ipv6 fd42:9::2/64"
	}
	if profile != "cipher-list" {
		cipherProfile.Legacy = cipher
	}
	push := fmt.Sprintf("PUSH_REPLY,%s,peer-id %d", addresses, peerID)
	if len(cipherProfile.Pushed) != 0 {
		push += ",data-ciphers " + strings.Join(cipherProfile.Pushed, ":")
	}
	if cipherProfile.Legacy != "" {
		push += ",cipher " + cipherProfile.Legacy
	}
	pushed, err := openvpn.ParsePushReply(push)
	check(err)
	config := openvpn.ClientConfig{Cipher: cipher, DataCiphers: cipherProfile.Offered, FallbackCipher: cipherProfile.Fallback}
	chosen, cipherErr := config.NegotiateCipher(pushed.DataCiphers, pushed.Cipher)
	var data *openvpn.DataChannel
	if cipherErr == nil {
		keys, err := openvpn.DeriveClientKeyMaterial(sources, client, server, openvpn.CipherKeyLength(chosen))
		check(err)
		keys = &openvpn.KeyMaterial{
			SendCipherKey: keys.RecvCipherKey, RecvCipherKey: keys.SendCipherKey,
			SendHMACKey: keys.RecvHMACKey, RecvHMACKey: keys.SendHMACKey,
		}
		data, cipherErr = openvpn.NewDataChannel(keys, chosen, openvpn.AuthSHA256, peerID, 0)
	}
	earlyMarker := traceMTU || profile == "cipher-list"
	if earlyMarker {
		fmt.Println("authenticated")
	}
	_, err = io.WriteString(stream, push+"\x00")
	if cipherErr != nil {
		// An authenticated client can close as soon as it processes the push.
		if err == nil {
			ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			if data, err := mux.ReadDataPacket(ctx); len(data) != 0 || err == nil {
				log.Fatal("unexpected data from client after rejected cipher")
			}
		}
		fmt.Println("no-data")
		return
	}
	check(err)
	if !earlyMarker {
		fmt.Println("authenticated")
	}

	go func() {
		buffer := make([]byte, 65536)
		sizes := []int{0}
		for {
			_, err := stack.Read([][]byte{buffer}, sizes, 0)
			if err != nil {
				return
			}
			packet, err := data.Encrypt(buffer[:sizes[0]])
			check(err)
			if err := mux.WriteDataPacket(ctx, packet); err != nil {
				return
			}
		}
	}()
	for {
		packet, err := mux.ReadDataPacket(ctx)
		if err != nil {
			return
		}
		ip, err := data.Decrypt(packet)
		check(err)
		if openvpn.IsPingPacket(ip) {
			fmt.Println("ping")
			continue
		}
		if traceMTU {
			fmt.Fprintf(os.Stderr, "ip packet v%d %d\n", ip[0]>>4, len(ip))
		}
		_, err = stack.Write([][]byte{ip}, 0)
		check(err)
	}
}

func serveDNS(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert tls.Certificate, bindPort uint16) (int, int) {
	bind := netip.AddrPortFrom(v4, bindPort)
	tcp, err := stack.ListenTCP(ctx, "tcp4", bind)
	check(err)
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := stack.ListenUDP(ctx, "udp4", netip.AddrPortFrom(v4, uint16(port)))
	check(err)
	plainTLS, err := stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(v4, 0))
	check(err)
	dot := tls.NewListener(plainTLS, &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	})
	for _, entry := range []struct {
		network  string
		listener net.Listener
	}{{"tcp", tcp}, {"tls", dot}} {
		go func() {
			for {
				stream, err := entry.listener.Accept()
				if err != nil {
					return
				}
				go exchangeDNSStream(stream, entry.network, v4, v6)
			}
		}()
	}
	go func() {
		buffer := make([]byte, 4096)
		for {
			length, peer, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			if reply := dnsReply(buffer[:length], "udp", v4, v6); reply != nil {
				_, _ = udp.WriteTo(reply, peer)
			}
		}
	}()
	return port, plainTLS.Addr().(*net.TCPAddr).Port
}

func serveDoH(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert mtls.Certificate) int {
	listener, err := stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(v4, 0))
	check(err)
	port := listener.Addr().(*net.TCPAddr).Port
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	server := &http.Server{
		TLSConfig:         &mtls.Config{Certificates: []mtls.Certificate{cert}, MinVersion: mtls.VersionTLS12},
		ReadHeaderTimeout: 3 * time.Second,
		Protocols:         &protocols,
		Handler:           dohHandler(2, "h2", "https", "/private/dns-query", port, v4, v6),
	}
	go func() { check(server.ServeTLS(listener, "", "")) }()
	return port
}

func servePlainDoH(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, port uint16, path string) int {
	listener, err := stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(v4, port))
	check(err)
	actualPort := listener.Addr().(*net.TCPAddr).Port
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	server := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		Protocols:         &protocols,
		Handler:           dohHandler(1, "", "http", path, actualPort, v4, v6),
	}
	go func() { check(server.Serve(listener)) }()
	return actualPort
}

func serveDoH3(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert mtls.Certificate) int {
	socket, err := stack.ListenUDP(ctx, "udp4", netip.AddrPortFrom(v4, 0))
	check(err)
	port := socket.LocalAddr().(*net.UDPAddr).Port
	server := &http3.Server{
		TLSConfig: dnsQUICConfig(cert, "h3"),
		Handler:   dohHandler(3, "h3", "h3", "/private/dns-query", port, v4, v6),
	}
	go func() { check(server.Serve(socket)) }()
	return port
}

func dohHandler(version int, alpn, protocol, path string, port int, v4, v6 netip.Addr) http.HandlerFunc {
	authority := fmt.Sprintf("%s:%d", dnsHost, port)
	return func(w http.ResponseWriter, r *http.Request) {
		transportOK := r.TLS != nil && r.TLS.NegotiatedProtocol == alpn && r.TLS.ServerName == dnsHost
		if version == 1 {
			fmt.Fprintf(os.Stderr, "plain doh %s %s %s %s connection=%q\n",
				r.RemoteAddr, r.Method, r.Host, r.URL.Path, r.Header.Get("Connection"))
			transportOK = r.TLS == nil && r.Proto == "HTTP/1.1" && r.ContentLength == 0 && !r.URL.IsAbs() &&
				r.Header.Get("User-Agent") == "" && r.Header.Get("Accept-Encoding") == "" &&
				r.Header.Get("Connection") == ""
		}
		if r.URL.Path != path || r.URL.EscapedPath() != path {
			log.Printf("%s DoH request path %q, expected %q", protocol, r.URL.EscapedPath(), path)
			http.Error(w, "unexpected DoH request path", http.StatusBadRequest)
			return
		}
		if !transportOK || r.ProtoMajor != version || r.Host != authority ||
			r.Method != http.MethodGet ||
			r.Header.Get("Accept") != "application/dns-message" || len(r.URL.Query()) != 1 {
			http.Error(w, "unexpected DoH request", http.StatusBadRequest)
			return
		}
		user, password, ok := r.BasicAuth()
		if !ok || user != "doh-fixture" || password != "local-doh-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil || len(wire) < 12 || binary.BigEndian.Uint16(wire) != 0 {
			http.Error(w, "invalid DoH query", http.StatusBadRequest)
			return
		}
		reply := dnsReply(wire, protocol, v4, v6)
		if reply == nil {
			http.Error(w, "invalid DoH question", http.StatusBadRequest)
			return
		}
		if version == 1 {
			var query dns.Msg
			check(query.Unpack(wire))
			if query.Question[0].Name == "reroute.openvpn.fixture." {
				w.Header().Set("Connection", "close")
			}
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}
}

func dnsQUICConfig(cert mtls.Certificate, alpn string) *mtls.Config {
	return &mtls.Config{
		Certificates: []mtls.Certificate{cert},
		NextProtos:   []string{alpn},
		GetConfigForClient: func(hello *mtls.ClientHelloInfo) (*mtls.Config, error) {
			fmt.Fprintf(os.Stderr, "quic tls %s %s\n", alpn, hello.ServerName)
			return nil, nil
		},
	}
}

func serveDoQ(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert mtls.Certificate) int {
	socket, err := stack.ListenUDP(ctx, "udp4", netip.AddrPortFrom(v4, 0))
	check(err)
	listener, err := quic.Listen(socket, dnsQUICConfig(cert, "doq"), nil)
	check(err)
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go serveDoQConnection(ctx, conn, v4, v6)
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr).Port
}

func serveDoQConnection(ctx context.Context, conn *quic.Conn, v4, v6 netip.Addr) {
	tls := conn.ConnectionState().TLS
	if tls.ServerName != dnsHost || tls.NegotiatedProtocol != "doq" {
		_ = conn.CloseWithError(0, "unexpected DoQ connection")
		return
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go answerDoQ(stream, v4, v6)
	}
}

func answerDoQ(stream *quic.Stream, v4, v6 netip.Addr) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(4 * time.Second))
	var length uint16
	if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
		return
	}
	wire := make([]byte, length)
	if _, err := io.ReadFull(stream, wire); err != nil || len(wire) < 12 || binary.BigEndian.Uint16(wire) != 0 {
		return
	}
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n != 0 || err != io.EOF {
		return
	}
	if reply := dnsReply(wire, "quic", v4, v6); reply != nil {
		length := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		_, _ = stream.Write(append(length, reply...))
	}
}

func exchangeDNSStream(stream net.Conn, network string, v4, v6 netip.Addr) {
	defer stream.Close()
	var length uint16
	for {
		if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
			return
		}
		query := make([]byte, length)
		if _, err := io.ReadFull(stream, query); err != nil {
			return
		}
		reply := dnsReply(query, network, v4, v6)
		if reply == nil {
			return
		}
		wire := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		if _, err := stream.Write(append(wire, reply...)); err != nil {
			return
		}
	}
}

func dnsReply(wire []byte, network string, v4, v6 netip.Addr) []byte {
	var query, reply dns.Msg
	if query.Unpack(wire) != nil || len(query.Question) != 1 {
		return nil
	}
	question := query.Question[0]
	reply.SetReply(&query)
	fmt.Fprintf(os.Stderr, "dns %s %s %d\n", network, question.Name, question.Qtype)
	header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}
	switch question.Name {
	case "truncate.openvpn.fixture.":
		reply.Truncated = network == "udp"
		if !reply.Truncated && question.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: v4.AsSlice()}}
		}
	case "ipv4.openvpn.fixture.", "reroute.openvpn.fixture.":
		if question.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: v4.AsSlice()}}
		}
	case "ipv6.openvpn.fixture.":
		if question.Qtype == dns.TypeAAAA {
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: v6.AsSlice()}}
		}
	default:
		reply.Rcode = dns.RcodeNameError
	}
	replyWire, err := reply.Pack()
	check(err)
	return replyWire
}

func keyExchange(stream io.ReadWriter, options, peerInfo string) openvpn.KeySource2 {
	var sources openvpn.KeySource2
	var header [5]byte
	_, err := io.ReadFull(stream, header[:])
	check(err)
	if header != [5]byte{0, 0, 0, 0, openvpn.KeyMethod2} {
		log.Fatal("unexpected key-method header")
	}
	for _, part := range [][]byte{sources.Client.PreMaster[:], sources.Client.Random1[:], sources.Client.Random2[:]} {
		_, err := io.ReadFull(stream, part)
		check(err)
	}
	for _, expected := range []string{
		options,
		user, password,
		peerInfo,
	} {
		var length uint16
		check(binary.Read(stream, binary.BigEndian, &length))
		field := make([]byte, length)
		_, err := io.ReadFull(stream, field)
		check(err)
		if string(field) != expected+"\x00" {
			log.Fatal("unexpected key-method field")
		}
	}
	_, err = rand.Read(sources.Server.Random1[:])
	check(err)
	_, err = rand.Read(sources.Server.Random2[:])
	reply := append(header[:], sources.Server.Random1[:]...)
	reply = append(reply, sources.Server.Random2[:]...)
	serverOptions := []byte("V4,dev-type tun,tls-server\x00")
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(serverOptions)))
	reply = append(reply, serverOptions...)
	reply = append(reply, 0, 0, 0, 0, 0, 0)
	_, err = stream.Write(reply)
	check(err)
	request := make([]byte, len("PUSH_REQUEST\x00"))
	_, err = io.ReadFull(stream, request)
	check(err)
	if string(request) != "PUSH_REQUEST\x00" {
		log.Fatal("expected PUSH_REQUEST")
	}
	return sources
}

func serveEcho(ctx context.Context, stack *mipstack.Stack, addr netip.Addr) echo {
	bind := netip.AddrPortFrom(addr, 0)
	tcp, err := stack.ListenTCP(ctx, "tcp", bind)
	check(err)
	udp, err := stack.ListenUDP(ctx, "udp", bind)
	check(err)
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		buffer := make([]byte, 65536)
		for {
			n, peer, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			if os.Getenv("MAHORO_PACKET_PROBE") == "1" && bytes.HasPrefix(buffer[:n], []byte("window ")) {
				// A small request elicits an independently sized response, so
				// listener truncation cannot hide the outbound receive boundary.
				var size, delay int
				var value byte
				if _, err := fmt.Sscanf(string(buffer[:n]), "window %d %d %d", &size, &value, &delay); err == nil &&
					size >= 0 && size <= 65507 && delay >= 0 && delay <= 10000 {
					time.AfterFunc(time.Duration(delay)*time.Millisecond, func() {
						_, _ = udp.WriteTo(bytes.Repeat([]byte{value}, size), peer)
					})
				}
				continue
			}
			_, _ = udp.WriteTo(buffer[:n], peer)
		}
	}()
	return echo{addr.String(), tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port}
}

func certificate() (tls.Certificate, []byte) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local OpenVPN fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dnsHost},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, DNSNames: []string{dnsHost},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	check(err)
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	check(err)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, ca
}

type prefixedPackets struct {
	openvpn.PacketIO
	first []byte
}

func (p *prefixedPackets) ReadPacket() ([]byte, error) {
	if p.first != nil {
		packet := p.first
		p.first = nil
		return packet, nil
	}
	return p.PacketIO.ReadPacket()
}

type udpPackets struct {
	socket *net.UDPConn
	peer   *net.UDPAddr
	first  []byte
}

func (p *udpPackets) ReadPacket() ([]byte, error) {
	if p.first != nil {
		packet := p.first
		p.first = nil
		return packet, nil
	}
	packet := make([]byte, 65536)
	for {
		count, source, err := p.socket.ReadFromUDP(packet)
		if err != nil {
			return nil, err
		}
		if source.AddrPort() == p.peer.AddrPort() {
			return packet[:count], nil
		}
	}
}

func (p *udpPackets) WritePacket(packet []byte) error {
	_, err := p.socket.WriteToUDP(packet, p.peer)
	return err
}
func (p *udpPackets) Close() error         { return p.socket.Close() }
func (p *udpPackets) LocalAddr() net.Addr  { return p.socket.LocalAddr() }
func (p *udpPackets) RemoteAddr() net.Addr { return p.peer }

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
