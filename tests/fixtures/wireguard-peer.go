// WireGuard interoperability peer using the pinned Mihomo dependencies.
package main

import (
	"context"
	"crypto/ecdh"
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
	"sync"
	"time"

	amneziav3 "github.com/metacubex/amneziawg-go/device"
	amnezia "github.com/metacubex/amneziawg-go/device_v1"
	stack "github.com/metacubex/sing-wireguard"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/miekg/dns"
)

type loopbackBind struct {
	sync.RWMutex
	local  netip.Addr
	socket *net.UDPConn
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.Lock()
	defer b.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.local, port)))
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	read := func(packets [][]byte, sizes []int, peers []conn.Endpoint) (int, error) {
		size, peer, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0], peers[0] = size, &conn.StdNetEndpoint{AddrPort: peer}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *loopbackBind) Close() error {
	b.Lock()
	defer b.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *loopbackBind) Send(packets [][]byte, peer conn.Endpoint) error {
	b.RLock()
	socket := b.socket
	b.RUnlock()
	if socket == nil {
		return net.ErrClosed
	}
	addr := peer.(*conn.StdNetEndpoint).AddrPort
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, addr); err != nil {
			return err
		}
	}
	return nil
}

func (*loopbackBind) BatchSize() int       { return 1 }
func (*loopbackBind) SetMark(uint32) error { return nil }
func (*loopbackBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(text)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: addr}, nil
}

type echoPorts struct {
	IP  string `json:"ip"`
	TCP uint16 `json:"tcp"`
	UDP uint16 `json:"udp"`
}

func echo(stack *stack.StackDevice, addr netip.Addr) echoPorts {
	ctx := context.Background()
	family := "4"
	if addr.Is6() {
		family = "6"
	}
	tcp, err := stack.ListenTCP(ctx, "tcp"+family, netip.AddrPortFrom(addr, 0))
	check(err)
	go func() {
		for {
			stream, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	udp, err := stack.ListenUDP(ctx, "udp"+family, netip.AddrPortFrom(addr, 0))
	check(err)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(buffer[:n], peer)
		}
	}()
	return echoPorts{addr.String(), uint16(tcp.Addr().(*net.TCPAddr).Port), uint16(udp.LocalAddr().(*net.UDPAddr).Port)}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func dnsReply(query []byte, v4, v6 netip.Addr, network string) []byte {
	var req dns.Msg
	if req.Unpack(query) != nil || len(req.Question) != 1 {
		return nil
	}
	question := req.Question[0]
	var reply dns.Msg
	reply.SetReply(&req)
	fmt.Fprintf(os.Stderr, "dns %s %s %d\n", network, question.Name, question.Qtype)
	header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}
	switch question.Name {
	case "truncated.wg.test.":
		if network == "udp" {
			reply.Truncated = true
		} else if question.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: v4.AsSlice()}}
		}
	case "first.wg.test.", "second.wg.test.":
		switch question.Qtype {
		case dns.TypeA:
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: v4.AsSlice()}}
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: v6.AsSlice()}}
		}
	case "ipv4.wg.test.":
		if question.Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: v4.AsSlice()}}
		}
	case "ipv6.wg.test.":
		if question.Qtype == dns.TypeAAAA {
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: v6.AsSlice()}}
		}
	default:
		reply.Rcode = dns.RcodeNameError
	}
	wire, err := reply.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func serveDnsStream(stream net.Conn, v4, v6 netip.Addr, network string) {
	defer stream.Close()
	var header [2]byte
	for {
		if _, err := io.ReadFull(stream, header[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(stream, query); err != nil {
			return
		}
		reply := dnsReply(query, v4, v6, network)
		if reply == nil {
			return
		}
		binary.BigEndian.PutUint16(header[:], uint16(len(reply)))
		if _, err := stream.Write(append(header[:], reply...)); err != nil {
			return
		}
	}
}

func serveDnsListener(listener net.Listener, v4, v6 netip.Addr, network string) {
	go func() {
		for {
			stream, err := listener.Accept()
			if err != nil {
				return
			}
			go serveDnsStream(stream, v4, v6, network)
		}
	}()
}

func serveDns(stack *stack.StackDevice, v4, v6 netip.Addr) uint16 {
	ctx := context.Background()
	tcp, err := stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(v4, 0))
	check(err)
	port := uint16(tcp.Addr().(*net.TCPAddr).Port)
	udp, err := stack.ListenUDP(ctx, "udp4", netip.AddrPortFrom(v4, port))
	check(err)
	serveDnsListener(tcp, v4, v6, "tcp")
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, remote, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			if reply := dnsReply(buffer[:n], v4, v6, "udp"); reply != nil {
				_, _ = udp.WriteTo(reply, remote)
			}
		}
	}()
	return port
}

func serveDot(stack *stack.StackDevice, v4, v6 netip.Addr) (uint16, string) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "WireGuard DNS fixture CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caWire, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	check(err)
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"resolver.wg.test"},
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	wire, err := x509.CreateCertificate(rand.Reader, certificate, ca, &key.PublicKey, caKey)
	check(err)
	tcp, err := stack.ListenTCP(context.Background(), "tcp4", netip.AddrPortFrom(v4, 0))
	check(err)
	listener := tls.NewListener(tcp, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{wire}, PrivateKey: key}},
	})
	serveDnsListener(listener, v4, v6, "tls")
	return uint16(tcp.Addr().(*net.TCPAddr).Port), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caWire}))
}

func main() {
	if len(os.Args) < 3 || len(os.Args) > 4 {
		log.Fatal("expected local IPv4 and IPv6 addresses and an optional client public key")
	}
	v4, v6 := netip.MustParseAddr(os.Args[1]), netip.MustParseAddr(os.Args[2])
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	clientPublic := clientKey.PublicKey().Bytes()
	if len(os.Args) == 4 {
		clientPublic, err = base64.StdEncoding.DecodeString(os.Args[3])
		check(err)
	}
	var psk [32]byte
	_, err = rand.Read(psk[:])
	check(err)
	stack, err := stack.NewStackDevice([]netip.Prefix{
		netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128),
	}, 1408)
	check(err)
	local := netip.MustParseAddr("127.0.0.1")
	if os.Getenv("MAHORO_WG_PEER_IPV6") == "1" {
		local = netip.IPv6Loopback()
	}
	bind := &loopbackBind{local: local}
	var peer interface {
		Close()
		IpcSet(string) error
		Up() error
	}
	logger := device.NewLogger(device.LogLevelSilent, "")
	awg := os.Getenv("MAHORO_AWG_PEER")
	switch os.Getenv("MAHORO_AWG_VERSION") {
	case "legacy":
		peer = amnezia.NewDevice(stack, bind, logger, 1)
	case "3":
		peer = amneziav3.NewDevice(stack, bind, logger, 1)
	default:
		peer = device.NewDevice(stack, bind, logger, 1)
	}
	defer peer.Close()
	config := fmt.Sprintf("private_key=%x\n%spublic_key=%x\npreshared_key=%x\nallowed_ip=10.173.0.2/32\nallowed_ip=fd73::2/128\n",
		serverKey.Bytes(), awg, clientPublic, psk)
	check(peer.IpcSet(config))
	check(peer.Up())
	bind.RLock()
	port := bind.socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	bind.RUnlock()
	dotPort, certificate := serveDot(stack, v4, v6)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"port": port, "public": base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		"client-public": base64.StdEncoding.EncodeToString(clientPublic),
		"private":       base64.StdEncoding.EncodeToString(clientKey.Bytes()), "psk": base64.StdEncoding.EncodeToString(psk[:]),
		"echo": []echoPorts{echo(stack, v4), echo(stack, v6)},
		"dns":  serveDns(stack, v4, v6),
		"dot":  dotPort, "certificate": certificate,
	}))
	_, _ = io.Copy(io.Discard, os.Stdin)
}
