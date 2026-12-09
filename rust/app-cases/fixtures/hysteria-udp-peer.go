package main

import (
	"bytes"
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

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/hysteria/conns/udp"
	"github.com/metacubex/mihomo/transport/hysteria/conns/wechat"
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

type checkWeChatHeader struct{ net.PacketConn }

func (c checkWeChatHeader) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && (n <= 13 ||
		!bytes.Equal(p[:2], []byte{0xa1, 0x08}) ||
		!bytes.Equal(p[6:13], []byte{0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30})) {
		panic("Rust UDP datagram did not include the expected WeChat header")
	}
	return n, addr, err
}

func wrap(socket net.PacketConn, mode string) net.PacketConn {
	key := []byte{0, 'f', 'i', 'x', 't', 'u', 'r', 'e', 255}
	switch mode {
	case "udp-xplus":
		return udp.NewObfsUDPConn(socket, obfs.NewXPlusObfuscator(key))
	case "wechat":
		return wechat.NewObfsWeChatUDPConn(checkWeChatHeader{socket}, obfs.NewDummyObfuscator())
	case "wechat-xplus":
		return wechat.NewObfsWeChatUDPConn(checkWeChatHeader{socket}, obfs.NewXPlusObfuscator(key))
	default:
		panic("unknown Hysteria UDP mode " + mode)
	}
}

func main() {
	log.SetLevel(log.ERROR)
	addr, err := net.ResolveUDPAddr("udp", os.Args[1])
	check(err)
	socket, err := net.ListenUDP("udp", addr)
	check(err)
	defer socket.Close()

	cert := certificate()
	listener, err := quic.Listen(
		wrap(socket, os.Args[2]),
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
