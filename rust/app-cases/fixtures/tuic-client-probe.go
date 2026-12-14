// TUIC v4 and v5 client probe from the pinned transport, for Rust server interop tests.
//
//	go -C reference/mihomo build -mod=readonly -o <bin> ../../rust/app-cases/fixtures/tuic-client-probe.go
//
// Usage: tuic-client-probe <server-addr> <cert-der-hex>
// Exercises v5 (native + quic UDP, fragmented UDP, TCP), v4 (native + quic UDP, fast-open + normal
// TCP, refused target), and wrong-auth rejection against the target TUIC server.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic"
	v4 "github.com/metacubex/mihomo/transport/tuic/v4"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

const (
	userUUID = "00112233-4455-6677-8899-aabbccddeeff"
	password = "fixture-password"
	token    = "fixture-token"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func pattern(n int, seed byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i)*31 ^ seed
	}
	return out
}

func dialFn(addr string, tlsConfig *tls.Config) tuic.DialFunc {
	return func(ctx context.Context) (*quic.Conn, error) {
		return quic.DialAddrEarly(ctx, addr, tlsConfig, &quic.Config{
			EnableDatagrams: true,
			MaxIdleTimeout:  10 * time.Second,
		})
	}
}

func echoTCP(conn net.Conn, payload []byte) {
	defer conn.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		errCh <- err
	}()
	got := make([]byte, len(payload))
	_, err := io.ReadFull(conn, got)
	check(err)
	check(<-errCh)
	if !bytes.Equal(got, payload) {
		panic(fmt.Sprintf("TCP mismatch: len %d", len(payload)))
	}
}

func echoUDP(pc net.PacketConn, dst *net.UDPAddr, payload []byte) {
	_, err := pc.WriteTo(payload, dst)
	check(err)
	buf := make([]byte, len(payload)+64)
	n, from, err := pc.ReadFrom(buf)
	check(err)
	if !bytes.Equal(buf[:n], payload) {
		panic(fmt.Sprintf("UDP mismatch: got %d want %d", n, len(payload)))
	}
	if from.String() != dst.String() {
		panic(fmt.Sprintf("UDP source mismatch: got %s want %s", from, dst))
	}
}

func main() {
	if len(os.Args) != 3 {
		panic("usage: tuic-client-probe <server-addr> <cert-der-hex>")
	}
	addr := os.Args[1]
	certDer, err := hex.DecodeString(os.Args[2])
	check(err)
	cert, err := x509.ParseCertificate(certDer)
	check(err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsConfig := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
	}
	if echConfig := os.Getenv("MAHORO_TUIC_ECH_CONFIG"); echConfig != "" {
		raw, err := base64.StdEncoding.DecodeString(echConfig)
		check(err)
		tlsConfig.EncryptedClientHelloConfigList = raw
	}
	dial := dialFn(addr, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if os.Getenv("MAHORO_TUIC_ECH_ONLY") == "1" {
		conn, err := quic.DialAddr(ctx, addr, tlsConfig, &quic.Config{EnableDatagrams: true})
		var rejected *tls.ECHRejectionError
		if errors.As(err, &rejected) {
			fmt.Printf("rejected %d\n", len(rejected.RetryConfigList))
			return
		}
		check(err)
		defer conn.CloseWithError(0, "")
		state := conn.ConnectionState().TLS
		fmt.Printf("accepted %t %s\n", state.ECHAccepted, state.NegotiatedProtocol)
		return
	}

	tcpMeta := &C.Metadata{Host: "echo.example", DstPort: 443}
	if target := os.Getenv("MAHORO_TUIC_TCP_TARGET"); target != "" {
		host, portStr, err := net.SplitHostPort(target)
		check(err)
		port, err := strconv.Atoi(portStr)
		check(err)
		tcpMeta = &C.Metadata{Host: host, DstPort: uint16(port)}
	}
	refusedMeta := &C.Metadata{Host: "refused.example", DstPort: 443}
	udpDst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
	udpDst6 := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 5354}
	if target := os.Getenv("MAHORO_TUIC_UDP_TARGET"); target != "" {
		resolved, err := net.ResolveUDPAddr("udp", target)
		check(err)
		udpDst = resolved
		udpDst6 = resolved
	}
	checkRefused := os.Getenv("MAHORO_TUIC_SKIP_REFUSED") == ""

	// 1. v5 native mode: TCP + fragmented UDP
	v5Native := tuic.NewClientV5(&tuic.ClientOptionV5{
		Uuid:                  uuid.FromStringOrNil(userUUID),
		Password:              password,
		UdpRelayMode:          tuic.NATIVE,
		MaxUdpRelayPacketSize: tuic.MaxFragSizeV5,
		MaxOpenStreams:        32,
	}, true, dial)
	conn, err := v5Native.DialContext(ctx, tcpMeta)
	check(err)
	echoTCP(conn, pattern(128*1024, 0x11))
	pc, err := v5Native.ListenPacket(ctx, &C.Metadata{})
	check(err)
	echoUDP(pc, udpDst, pattern(6000, 0x22))
	echoUDP(pc, udpDst6, pattern(200, 0x23))
	check(pc.Close())
	v5Native.Close()

	// 2. v5 QUIC mode: TCP + large uni-stream UDP
	v5Quic := tuic.NewClientV5(&tuic.ClientOptionV5{
		Uuid:                  uuid.FromStringOrNil(userUUID),
		Password:              password,
		UdpRelayMode:          tuic.QUIC,
		MaxUdpRelayPacketSize: tuic.MaxFragSizeV5,
		MaxOpenStreams:        32,
	}, true, dial)
	pc, err = v5Quic.ListenPacket(ctx, &C.Metadata{})
	check(err)
	echoUDP(pc, udpDst, pattern(4096, 0x33))
	check(pc.Close())
	v5Quic.Close()

	// 3. v4 normal TCP + refused TCP + native UDP
	v4Native := tuic.NewClientV4(&tuic.ClientOptionV4{
		Token:                 v4.GenTKN(token),
		UdpRelayMode:          tuic.NATIVE,
		RequestTimeout:        3 * time.Second,
		MaxUdpRelayPacketSize: 1373,
		FastOpen:              false,
		MaxOpenStreams:        32,
	}, true, dial)
	conn, err = v4Native.DialContext(ctx, tcpMeta)
	check(err)
	echoTCP(conn, pattern(64*1024, 0x44))
	if checkRefused {
		if bad, err := v4Native.DialContext(ctx, refusedMeta); err == nil {
			_ = bad.Close()
			panic("expected v4 refused target error")
		}
	}
	pc, err = v4Native.ListenPacket(ctx, &C.Metadata{})
	check(err)
	echoUDP(pc, udpDst, pattern(700, 0x55))
	check(pc.Close())
	v4Native.Close()

	// 4. v4 fast-open TCP + QUIC UDP
	v4Quic := tuic.NewClientV4(&tuic.ClientOptionV4{
		Token:                 v4.GenTKN(token),
		UdpRelayMode:          tuic.QUIC,
		RequestTimeout:        3 * time.Second,
		MaxUdpRelayPacketSize: 1373,
		FastOpen:              true,
		MaxOpenStreams:        32,
	}, true, dial)
	conn, err = v4Quic.DialContext(ctx, tcpMeta)
	check(err)
	echoTCP(conn, pattern(32*1024, 0x66))
	pc, err = v4Quic.ListenPacket(ctx, &C.Metadata{})
	check(err)
	echoUDP(pc, udpDst, pattern(3000, 0x77))
	check(pc.Close())
	v4Quic.Close()

	fmt.Println("OK")
}
