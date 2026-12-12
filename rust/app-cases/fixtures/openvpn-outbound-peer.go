// A local pinned Go OpenVPN peer with an in-memory dual-stack IP echo target.
// Run with the client transport (tcp or udp), optionally followed by dns.
// The first stdout line is JSON.
package main

import (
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
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/openvpn"
	"github.com/metacubex/mipstack"
	"github.com/miekg/dns"
	"golang.org/x/net/http2"
)

const (
	user     = "local-openvpn-fixture"
	password = "local-fixture-password"
	peerID   = 42
)

type echo struct {
	IP  string `json:"ip"`
	TCP int    `json:"tcp"`
	UDP int    `json:"udp"`
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 || (os.Args[1] != "tcp" && os.Args[1] != "udp") ||
		(len(os.Args) == 3 && os.Args[2] != "dns") {
		log.Fatal("expected tcp or udp, optionally followed by dns")
	}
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
	var resolver, dot, doh int
	if len(os.Args) == 3 {
		resolver, dot = serveDNS(ctx, stack, v4.Addr(), v6.Addr(), cert)
		doh = serveDoH(ctx, stack, v4.Addr(), v6.Addr(), cert)
	}
	var packets openvpn.PacketIO
	publish := func(port int) {
		check(json.NewEncoder(os.Stdout).Encode(map[string]any{
			"port": port, "ca": string(ca), "targets": targets, "cipher": cipher,
			"dns": resolver, "dot": dot, "doh": doh,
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
	sources := keyExchange(stream, transport, cipher)
	keys, err := openvpn.DeriveClientKeyMaterial(sources, client, server, openvpn.CipherKeyLength(cipher))
	check(err)
	keys = &openvpn.KeyMaterial{
		SendCipherKey: keys.RecvCipherKey, RecvCipherKey: keys.SendCipherKey,
		SendHMACKey: keys.RecvHMACKey, RecvHMACKey: keys.SendHMACKey,
	}
	data, err := openvpn.NewDataChannel(keys, cipher, openvpn.AuthSHA256, peerID, 0)
	check(err)
	_, err = fmt.Fprintf(stream, "PUSH_REPLY,ifconfig 10.42.9.2 255.255.255.0,ifconfig-ipv6 fd42:9::2/64,peer-id %d,cipher %s\x00", peerID, cipher)
	check(err)
	fmt.Println("authenticated")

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
		_, err = stack.Write([][]byte{ip}, 0)
		check(err)
	}
}

func serveDNS(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert tls.Certificate) (int, int) {
	bind := netip.AddrPortFrom(v4, 15353)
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

func serveDoH(ctx context.Context, stack *mipstack.Stack, v4, v6 netip.Addr, cert tls.Certificate) int {
	listener, err := stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(v4, 0))
	check(err)
	port := listener.Addr().(*net.TCPAddr).Port
	const hostname = "openvpn.fixture"
	server := &http.Server{
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" ||
				r.TLS.ServerName != hostname || r.Host != fmt.Sprintf("%s:%d", hostname, port) ||
				r.Method != http.MethodGet || r.URL.Path != "/private/dns-query" ||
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
			reply := dnsReply(wire, "https", v4, v6)
			if reply == nil {
				http.Error(w, "invalid DoH question", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(reply)
		}),
	}
	check(http2.ConfigureServer(server, &http2.Server{}))
	server.TLSConfig.NextProtos = []string{"h2"}
	go func() {
		_ = server.Serve(tls.NewListener(listener, server.TLSConfig))
	}()
	return port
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

func keyExchange(stream io.ReadWriter, transport, cipher string) openvpn.KeySource2 {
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
		openvpn.InstallScriptOptionsString(transport, cipher, openvpn.AuthSHA256, ""),
		user, password,
		openvpn.InstallScriptPeerInfo(cipher, nil, "", nil),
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
	options := []byte("V4,dev-type tun,tls-server\x00")
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(options)))
	reply = append(reply, options...)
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
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "openvpn.fixture"},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, DNSNames: []string{"openvpn.fixture"},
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
