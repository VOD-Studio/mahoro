package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/hysteria/conns/udp"
	"github.com/metacubex/mihomo/transport/hysteria/obfs"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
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
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &key.PublicKey, key)
	check(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	addr, err := net.ResolveUDPAddr("udp", os.Args[1])
	check(err)
	socket, err := net.ListenUDP("udp", addr)
	check(err)
	defer socket.Close()

	cert := certificate()
	listener, err := quic.Listen(
		udp.NewObfsUDPConn(socket, obfs.NewXPlusObfuscator([]byte{0, 'f', 'i', 'x', 't', 'u', 'r', 'e', 255})),
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"hysteria"}},
		&quic.Config{EnableDatagrams: true, DisablePathMTUDiscovery: true},
	)
	check(err)
	defer listener.Close()
	fmt.Println(listener.Addr())
	fmt.Println(hex.EncodeToString(cert.Certificate[0]))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := listener.Accept(ctx)
	check(err)
	stream, err := conn.AcceptStream(ctx)
	check(err)
	deadline, _ := ctx.Deadline()
	check(stream.SetDeadline(deadline))
	n, err := io.Copy(stream, stream)
	check(err)
	if n != 128*1024 {
		panic(fmt.Sprintf("expected 128 KiB, echoed %d bytes", n))
	}
	check(stream.Close())
	payload, err := conn.ReceiveDatagram(ctx)
	check(err)
	check(conn.SendDatagram(payload))
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
		panic(ctx.Err())
	}
}
