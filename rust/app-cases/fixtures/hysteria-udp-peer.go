package main

import (
	"bytes"
	"context"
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
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/hysteria/conns/udp"
	"github.com/metacubex/mihomo/transport/hysteria/conns/wechat"
	"github.com/metacubex/mihomo/transport/hysteria/core"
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
	case "plain":
		return socket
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
	switch os.Args[3] {
	case "transport":
		serveTransport(ctx, conn)
	case "tcp":
		serveTCP(ctx, conn)
	default:
		panic("unknown Hysteria fixture scenario")
	}
}

func serveTransport(ctx context.Context, conn *quic.Conn) {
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
	waitClosed(ctx, conn)
}

func serveTCP(ctx context.Context, conn *quic.Conn) {
	control, err := conn.AcceptStream(ctx)
	check(err)
	deadline, _ := ctx.Deadline()
	check(control.SetDeadline(deadline))
	hello, err := core.ReadClientHello(control)
	check(err)
	if hello.SendBPS != 75_000_000 || hello.RecvBPS != 120_000_000 {
		panic(fmt.Sprintf("unexpected Hysteria rates %d/%d", hello.SendBPS, hello.RecvBPS))
	}
	if !bytes.Equal(hello.Auth, []byte{'h', 0, 255}) {
		check(core.WriteServerHello(control, core.ServerHello{Message: "invalid fixture credentials"}))
		waitClosed(ctx, conn)
		var closed *quic.ApplicationError
		if !errors.As(context.Cause(conn.Context()), &closed) ||
			closed.ErrorCode != 2 || closed.ErrorMessage != "auth error" {
			panic(fmt.Sprintf("unexpected auth close: %v", context.Cause(conn.Context())))
		}
		return
	}
	check(core.WriteServerHello(control, core.ServerHello{
		OK: true, SendBPS: 93_000_000, RecvBPS: 64_000_000, Message: "welcome",
	}))
	var streams sync.WaitGroup
	for range 4 {
		stream, err := conn.AcceptStream(ctx)
		check(err)
		check(stream.SetDeadline(deadline))
		streams.Go(func() { echoTCP(stream) })
	}
	streams.Wait()
	waitClosed(ctx, conn)
}

func echoTCP(stream *quic.Stream) {
	defer stream.Close()
	request, err := core.ReadClientRequest(stream)
	check(err)
	if request.UDP {
		panic("expected a TCP request")
	}
	switch request.Host {
	case "echo.example":
		if request.Port != 8443 {
			panic(fmt.Sprintf("unexpected domain port %d", request.Port))
		}
	case "2001:db8::5":
		if request.Port != 443 {
			panic(fmt.Sprintf("unexpected IPv6 port %d", request.Port))
		}
		var first [1]byte
		_, err := io.ReadFull(stream, first[:])
		check(err)
		if first[0] != 'F' {
			panic("expected data before the TCP reply for Fast Open")
		}
		check(core.WriteServerResponse(stream, core.ServerResponse{OK: true, Message: "opened"}))
		_, err = stream.Write(first[:])
		check(err)
		_, err = io.Copy(stream, stream)
		check(err)
		return
	case "reject.example":
		check(core.WriteServerResponse(stream, core.ServerResponse{Message: "target refused"}))
		return
	default:
		panic("unexpected Hysteria target " + request.Host)
	}
	check(core.WriteServerResponse(stream, core.ServerResponse{OK: true, Message: "opened"}))
	_, err = io.Copy(stream, stream)
	check(err)
}

func waitClosed(ctx context.Context, conn *quic.Conn) {
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
		panic(ctx.Err())
	}
}
