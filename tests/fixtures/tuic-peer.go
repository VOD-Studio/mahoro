// TUIC v4 and v5 server from the pinned transport, for Rust client interop tests and outbound parity.
//
//	go -C reference/mihomo build -mod=readonly -o <bin> ../../tests/fixtures/tuic-peer.go
//
// Usage: tuic-peer <bind>. It prints the bound address and the certificate in hex, then one line
// per event: "client <addr>" for each new client UDP address, "hello <sni|-> <alpn,...>" for each
// TLS ClientHello, "tcp <target>" and "tcp-eof <target>" for proxied streams, which echo until EOF,
// "uot-request <connect> <destination>" for UDP-over-TCP v2 requests, and "udp <target> <len>" for
// packets, which are echoed from the target address. v5 clients log in with the UUID and password
// below and v4 clients with the token. A v4 connect to host refused.example is answered as failed,
// and one to slow.example only after a second. MAHORO_TUIC_ALPN sets the server's comma-separated
// ALPN list, "h3" by default. It exits when stdin closes.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/tuic"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/quic-go"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
	"github.com/metacubex/tls"
)

const (
	userUUID = "00112233-4455-6677-8899-aabbccddeeff"
	password = "fixture-password"
	token    = "fixture-token"
)

var printMu sync.Mutex

func event(format string, args ...any) {
	printMu.Lock()
	defer printMu.Unlock()
	fmt.Printf(format+"\n", args...)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// watchedConn reports each new client address before the QUIC listener reads its packets.
type watchedConn struct {
	net.PacketConn
	mu   sync.Mutex
	seen map[string]bool
}

func (c *watchedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.mu.Lock()
		if !c.seen[addr.String()] {
			c.seen[addr.String()] = true
			event("client %s", addr)
		}
		c.mu.Unlock()
	}
	return n, addr, err
}

func certificate() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now()
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &key.PublicKey, key)
	check(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	packetConn, err := net.ListenPacket("udp", os.Args[1])
	check(err)
	cert := certificate()
	alpn := []string{"h3"}
	if value := os.Getenv("MAHORO_TUIC_ALPN"); value != "" {
		alpn = strings.Split(value, ",")
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   alpn,
		MinVersion:   tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni := hello.ServerName
			if sni == "" {
				sni = "-"
			}
			event("hello %s %s", sni, strings.Join(hello.SupportedProtos, ","))
			return nil, nil
		},
	}
	if echKey := os.Getenv("MAHORO_TUIC_ECH_KEY"); echKey != "" {
		check(ech.LoadECHKey(echKey, tlsConfig))
	}
	server, err := tuic.NewServer(&tuic.ServerOption{
		HandleTcpFn: func(conn net.Conn, addr socks5.Addr, _ ...inbound.Addition) error {
			target := addr.String()
			event("tcp %s", target)
			switch {
			case strings.HasPrefix(target, "refused.example:"):
				return errors.New("refused")
			case strings.HasPrefix(target, "slow.example:"):
				time.Sleep(time.Second)
			}
			go func() {
				defer conn.Close()
				// A v4 server writes its response after this function returns; echo after it.
				time.Sleep(20 * time.Millisecond)
				if target == uot.MagicAddress+":0" {
					request, err := uot.ReadRequest(conn)
					check(err)
					event("uot-request %t %s", request.IsConnect, request.Destination)
				}
				_, _ = io.Copy(conn, conn)
				event("tcp-eof %s", target)
			}()
			return nil
		},
		HandleUdpFn: func(addr socks5.Addr, packet C.UDPPacket, _ ...inbound.Addition) error {
			data := append([]byte(nil), packet.Data()...)
			event("udp %s %d", addr.String(), len(data))
			_, err := packet.WriteBack(data, M.ParseSocksaddr(addr.String()))
			return err
		},
		TlsConfig: tlsConfig,
		QuicConfig: &quic.Config{
			EnableDatagrams:       true,
			MaxIncomingStreams:    110,
			MaxIncomingUniStreams: 110,
			MaxDatagramFrameSize:  1400,
			Allow0RTT:             true,
		},
		Users:                 map[[16]byte]string{uuid.FromStringOrNil(userUUID): password},
		Tokens:                [][32]byte{tuic.GenTKN(token)},
		CongestionController:  "bbr",
		AuthenticationTimeout: time.Second,
		MaxUdpRelayPacketSize: 1500,
	}, &watchedConn{PacketConn: packetConn, seen: map[string]bool{}})
	check(err)
	fmt.Println(packetConn.LocalAddr())
	fmt.Println(hex.EncodeToString(cert.Certificate[0]))
	go func() { _ = server.Serve() }()
	_, _ = io.Copy(io.Discard, os.Stdin)
}
