package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/hysteria/conns/faketcp"
	"github.com/metacubex/mihomo/transport/hysteria/conns/udp"
	"github.com/metacubex/mihomo/transport/hysteria/conns/wechat"
	"github.com/metacubex/mihomo/transport/hysteria/core"
	"github.com/metacubex/mihomo/transport/hysteria/obfs"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing/common/bufio"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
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
	if value := os.Getenv("MAHORO_HYSTERIA_OBFS"); value != "" {
		key = []byte(value)
	}
	switch mode {
	case "plain":
		return socket
	case "udp-xplus":
		return udp.NewObfsUDPConn(socket, obfs.NewXPlusObfuscator(key))
	case "wechat":
		return wechat.NewObfsWeChatUDPConn(checkWeChatHeader{socket}, obfs.NewDummyObfuscator())
	case "wechat-xplus":
		return wechat.NewObfsWeChatUDPConn(checkWeChatHeader{socket}, obfs.NewXPlusObfuscator(key))
	case "salamander":
		return hysteria2.NewSalamanderConn(socket, key)
	case "gecko":
		return hysteria2.NewGeckoConn(socket, key, 512, 1200)
	case "faketcp":
		return socket
	case "faketcp-xplus":
		return faketcp.NewObfsFakeTCPConn(socket.(*faketcp.TCPConn), obfs.NewXPlusObfuscator(key))
	default:
		panic("unknown Hysteria UDP mode " + mode)
	}
}

func main() {
	log.SetLevel(log.ERROR)
	switch os.Args[1] {
	case "hysteria2-certificate":
		cert := certificate()
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		check(err)
		fmt.Printf("%x\n%x\n", cert.Certificate[0], key)
		return
	case "hysteria2-client":
		probeHysteria2(os.Args[2], os.Args[3], os.Args[4], len(os.Args) > 5 && os.Args[5] == "udp")
		return
	case "hysteria2-identity":
		probeHysteria2Identity(os.Args[2], os.Args[3], os.Args[4], os.Args[5:])
		return
	case "hysteria2-http":
		probeHysteria2HTTP(os.Args[2], os.Args[3], os.Args[4])
		return
	case "hysteria2-http-upstream":
		serveHysteria2HTTP(os.Args[2:])
		return
	case "faketcp-client":
		probeFakeTCP(os.Args[2], os.Args[3], os.Args[4])
		return
	}
	socket := listen(os.Args[1], os.Args[2])
	defer socket.Close()

	cert := certificate()
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"hysteria"}, MinVersion: tls.VersionTLS13,
	}
	if os.Args[2] == "salamander" || os.Args[2] == "gecko" || strings.HasPrefix(os.Args[3], "hysteria2") {
		tlsConfig.NextProtos = []string{"h3"}
	}
	if alpn := os.Getenv("MAHORO_HYSTERIA_ALPN"); alpn != "" {
		tlsConfig.NextProtos = []string{alpn}
	}
	if names := os.Getenv("MAHORO_HYSTERIA_ECH_KEY"); names != "" {
		check(ech.LoadECHKey(names, tlsConfig))
	}
	if ca := os.Getenv("MAHORO_HYSTERIA_CLIENT_CA"); ca != "" {
		tlsConfig.ClientCAs = x509.NewCertPool()
		if !tlsConfig.ClientCAs.AppendCertsFromPEM([]byte(ca)) {
			panic("invalid Hysteria fixture client CA")
		}
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if strings.HasPrefix(os.Args[3], "hysteria2") {
		serveHysteria2(socket, tlsConfig, os.Args[2], os.Args[3])
		return
	}
	listener, err := quic.Listen(
		wrap(socket, os.Args[2]),
		tlsConfig,
		&quic.Config{EnableDatagrams: true, DisablePathMTUDiscovery: true},
	)
	check(err)
	defer listener.Close()
	fmt.Println(listener.Addr())
	fmt.Println(hex.EncodeToString(cert.Certificate[0]))
	if os.Args[3] == "outbound" {
		serveOutbound(listener)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := listener.Accept(ctx)
	check(err)
	switch os.Args[3] {
	case "transport":
		serveTransport(ctx, conn)
	case "tcp":
		serveTCP(ctx, conn)
	case "udp":
		serveUDP(ctx, conn)
	default:
		panic("unknown Hysteria fixture scenario")
	}
}

func listen(address, mode string) net.PacketConn {
	if strings.HasPrefix(mode, "faketcp") {
		// FakeTCP captures segments for the configured port, so the caller must choose one.
		conn, err := faketcp.Listen("tcp", address)
		check(err)
		return conn
	}
	addr, err := net.ResolveUDPAddr("udp", address)
	check(err)
	socket, err := net.ListenUDP("udp", addr)
	check(err)
	return socket
}

// probeFakeTCP checks a 128 KiB stream echo and a datagram echo through a FakeTCP QUIC server.
func probeFakeTCP(address, mode, certHex string) {
	conn, err := faketcp.Dial("tcp", address)
	check(err)
	defer conn.Close()
	der, err := hex.DecodeString(certHex)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	remote, err := net.ResolveUDPAddr("udp", address)
	check(err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	transport := quic.Transport{Conn: wrap(conn, mode)}
	session, err := transport.Dial(ctx, remote, &tls.Config{
		RootCAs: roots, ServerName: "localhost", NextProtos: []string{"hysteria"}, MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true, DisablePathMTUDiscovery: true})
	check(err)
	stream, err := session.OpenStreamSync(ctx)
	check(err)
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte(i ^ (i >> 8))
	}
	go func() {
		_, err := stream.Write(payload)
		check(err)
		check(stream.Close())
	}()
	reply, err := io.ReadAll(stream)
	check(err)
	if !bytes.Equal(reply, payload) {
		panic("FakeTCP stream echo differs")
	}
	check(session.SendDatagram(payload[:1024]))
	datagram, err := session.ReceiveDatagram(ctx)
	check(err)
	if !bytes.Equal(datagram, payload[:1024]) {
		panic("FakeTCP datagram echo differs")
	}
	check(session.CloseWithError(0, "finished"))
	fmt.Println("ok")
}

func hysteria2TLSProbeConfig(trustFile string, clientFiles []string) *tls.Config {
	config := &tls.Config{ServerName: "localhost", NextProtos: []string{"h3"}}
	if trustFile == "ephemeral" {
		config.InsecureSkipVerify = true // Verify the generated self-signed identity below.
	} else {
		trust, err := os.ReadFile(trustFile)
		check(err)
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(trust) {
			panic("invalid Hysteria 2 trust bundle")
		}
	}
	if len(clientFiles) == 2 {
		client, err := tls.LoadX509KeyPair(clientFiles[0], clientFiles[1])
		check(err)
		config.Certificates = []tls.Certificate{client}
	}
	return config
}

func withHysteria2HTTP(address, mode string, config *tls.Config, probe func(context.Context, *http3.Transport, *quic.Conn)) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	remote, err := net.ResolveUDPAddr("udp", address)
	check(err)
	var socket net.PacketConn
	socket, err = net.ListenUDP("udp", nil)
	check(err)
	defer socket.Close()
	if mode == "salamander" {
		socket = hysteria2.NewSalamanderConn(socket, []byte("fixture-obfs"))
	}
	conn, err := quic.Dial(ctx, socket, remote, config, &quic.Config{})
	check(err)
	defer conn.CloseWithError(0, "")
	transport := &http3.Transport{
		TLSClientConfig: config,
		Dial:            func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) { return conn, nil },
	}
	defer transport.Close()
	probe(ctx, transport, conn)
}

func probeHysteria2Identity(address, mode, trustFile string, clientFiles []string) {
	config := hysteria2TLSProbeConfig(trustFile, clientFiles)
	withHysteria2HTTP(address, mode, config, func(ctx context.Context, transport *http3.Transport, conn *quic.Conn) {
		request := &http.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: address, Path: "/"}, Header: make(http.Header)}
		response, err := transport.RoundTrip(request.WithContext(ctx))
		check(err)
		defer response.Body.Close()
		if response.StatusCode != 404 {
			panic(fmt.Sprintf("unexpected default HTTP/3 status %d", response.StatusCode))
		}
		cert := conn.ConnectionState().TLS.PeerCertificates[0]
		if trustFile == "ephemeral" {
			key, ok := cert.PublicKey.(*rsa.PublicKey)
			if !ok || key.N.BitLen() != 2048 || cert.SerialNumber.Cmp(big.NewInt(1)) != 0 {
				panic("unexpected ephemeral Hysteria 2 identity")
			}
			check(cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature))
		}
		fmt.Printf("%x\n", sha256.Sum256(cert.Raw))
	})
}

func probeHysteria2HTTP(address, mode, trustFile string) {
	var input []struct {
		Method, Path, Authority string
		Headers                 map[string]string
		Body                    []byte
	}
	check(json.NewDecoder(os.Stdin).Decode(&input))
	withHysteria2HTTP(address, mode, hysteria2TLSProbeConfig(trustFile, nil), func(ctx context.Context, transport *http3.Transport, _ *quic.Conn) {
		for _, item := range input {
			target, err := url.Parse(item.Path)
			check(err)
			target.Scheme, target.Host = "https", address
			request := &http.Request{Method: item.Method, URL: target, Host: item.Authority, Header: make(http.Header)}
			if len(item.Body) > 0 {
				request.Body = io.NopCloser(bytes.NewReader(item.Body))
				request.ContentLength = int64(len(item.Body))
			}
			for name, value := range item.Headers {
				request.Header.Set(name, value)
			}
			response, err := transport.RoundTrip(request.WithContext(ctx))
			check(err)
			body, err := io.ReadAll(response.Body)
			check(err)
			check(response.Body.Close())
			check(json.NewEncoder(os.Stdout).Encode(map[string]any{
				"status": response.StatusCode, "headers": response.Header, "body": body, "trailers": response.Trailer,
			}))
		}
	})
}

func serveHysteria2HTTP(args []string) {
	listener, err := net.Listen("tcp", args[0])
	check(err)
	defer listener.Close()
	server := &stdhttp.Server{Handler: stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if strings.HasSuffix(r.URL.Path, "/redirect") {
			w.Header().Set("Location", "/unchanged")
			w.WriteHeader(307)
			return
		}
		body, err := io.ReadAll(r.Body)
		check(err)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Trailer", "X-Upstream-Trailer")
		w.Header().Set("X-Upstream-Trailer", "complete")
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "X-Remove")
			w.Header().Set("X-Remove", "hop-only")
		}
		check(json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method, "path": r.RequestURI, "host": r.Host, "proto": r.Proto,
			"echo": r.Header.Get("X-Echo"), "forwarded": r.Header.Get("Forwarded"),
			"forwardedFor": r.Header.Get("X-Forwarded-For"), "trailers": r.Header.Get("Te"),
			"bodyLen": len(body), "bodyHash": fmt.Sprintf("%x", sha256.Sum256(body)),
		}))
	})}
	if len(args) > 1 {
		check(server.ServeTLS(listener, args[1], args[2]))
	} else {
		check(server.Serve(listener))
	}
}

func probeHysteria2(address, mode, certHex string, udpEnabled bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	certDER, err := hex.DecodeString(certHex)
	check(err)
	cert, err := x509.ParseCertificate(certDER)
	check(err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"h3"}}
	options := hysteria2.ClientOptions{
		Context: ctx, Logger: logger.NOP(), TLSConfig: tlsConfig,
		ServerAddress: M.ParseSocksaddr(address), ReceiveBPS: 18_000_000, UdpMTU: 1197,
		PacketListener: qtls.PacketDialerFunc(func(ctx context.Context, network, _ string, _ netip.AddrPort) (net.PacketConn, error) {
			return new(net.ListenConfig).ListenPacket(ctx, network, "")
		}),
		QuicDialer: qtls.QuicDialerFunc(func(ctx context.Context, address string, listener qtls.PacketDialer, tlsConfig *tls.Config, config *quic.Config, _ bool) (net.PacketConn, *quic.Conn, error) {
			remote, err := net.ResolveUDPAddr("udp", address)
			if err != nil {
				return nil, nil, err
			}
			family := "udp4"
			if remote.IP.To4() == nil {
				family = "udp6"
			}
			packet, err := listener.ListenPacket(ctx, family, address, remote.AddrPort())
			if err != nil {
				return nil, nil, err
			}
			conn, err := quic.Dial(ctx, packet, remote, tlsConfig, config)
			if err != nil {
				packet.Close()
				return nil, nil, err
			}
			return packet, conn, nil
		}),
	}
	if mode == "salamander" {
		options.SalamanderPassword = "\x00fixture\xff"
	}
	if mode == "plain" {
		transport := &http3.Transport{TLSClientConfig: tlsConfig}
		request := &http.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: address, Path: "/"}, Header: make(http.Header)}
		response, err := transport.RoundTrip(request.WithContext(ctx))
		check(err)
		body, err := io.ReadAll(response.Body)
		check(err)
		check(response.Body.Close())
		check(transport.Close())
		if response.StatusCode != 404 || string(body) != "404 page not found\n" {
			panic(fmt.Sprintf("unexpected default HTTP/3 response: %d %q", response.StatusCode, body))
		}
	}
	options.Password = "wrong password"
	bad, err := hysteria2.NewClient(options)
	check(err)
	if _, err := bad.DialConn(ctx, M.ParseSocksaddr("invalid.test:80")); err == nil || !strings.Contains(err.Error(), "status code: 404") {
		panic(fmt.Sprintf("invalid credentials did not get HTTP 404: %v", err))
	}
	options.Password = "fixture-密码"
	client, err := hysteria2.NewClient(options)
	check(err)
	defer client.CloseWithError(os.ErrClosed)
	var group sync.WaitGroup
	group.Go(func() { probeHysteria2UDP(ctx, client, udpEnabled) })
	for _, target := range []string{"echo.example:443", "[2001:db8::2]:8443", "reject.invalid:80"} {
		group.Go(func() {
			conn, err := client.DialConn(ctx, M.ParseSocksaddr(target))
			check(err)
			defer conn.Close()
			deadline, _ := ctx.Deadline()
			check(conn.SetDeadline(deadline))
			if strings.HasPrefix(target, "reject.") {
				_, _ = conn.Write([]byte("must not be forwarded"))
				if _, err := conn.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "fixture rejected target") {
					panic(fmt.Sprintf("unexpected rejection: %v", err))
				}
				return
			}
			payload := bytes.Repeat([]byte("fixture-data"), 10_923)
			writer := make(chan error, 1)
			go func() {
				_, err := conn.Write(payload)
				writer <- err
			}()
			reply := make([]byte, len(payload))
			_, err = io.ReadFull(conn, reply)
			check(err)
			check(<-writer)
			if !bytes.Equal(reply, payload) {
				panic("invalid Hysteria 2 TCP echo")
			}
		})
	}
	group.Wait()
}

func probeHysteria2UDP(ctx context.Context, client *hysteria2.Client, enabled bool) {
	first, err := client.ListenPacket(ctx)
	if !enabled {
		if err == nil || !strings.Contains(err.Error(), "UDP disabled by server") {
			panic(fmt.Sprintf("expected UDP to be disabled: %v", err))
		}
		return
	}
	check(err)
	defer first.Close()
	second, err := client.ListenPacket(ctx)
	check(err)
	defer second.Close()
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::10]:5353"))
	deadline, _ := ctx.Deadline()
	check(first.SetReadDeadline(deadline))
	check(second.SetReadDeadline(deadline))
	write := func(conn net.PacketConn, payload []byte) {
		n, err := conn.WriteTo(payload, addr)
		check(err)
		if n != len(payload) {
			panic("short Hysteria 2 UDP send")
		}
	}
	read := func(conn net.PacketConn, payload []byte) {
		buffer := make([]byte, 4096)
		n, from, err := conn.ReadFrom(buffer)
		check(err)
		if from.String() != addr.String() || !bytes.Equal(buffer[:n], payload) {
			panic(fmt.Sprintf("Hysteria 2 UDP associated the wrong datagram: %s, %d bytes", from, n))
		}
	}
	one, two := bytes.Repeat([]byte{0x42}, 4096), bytes.Repeat([]byte{0x9f}, 3998)
	write(first, one)
	write(second, two)
	read(second, two)
	read(first, one)
	write(first, nil)
	read(first, nil)
	time.Sleep(750 * time.Millisecond)
	write(first, []byte("same id after idle expiry"))
	read(first, []byte("same id after idle expiry"))
}

func serveHysteria2(socket net.PacketConn, tlsConfig *tls.Config, mode, scenario string) {
	options := hysteria2.ServiceOptions{
		Context: context.Background(), Logger: logger.NOP(), TLSConfig: tlsConfig,
		Handler: hysteria2Echo{}, ReceiveBPS: 64_000_000, UDPTimeout: time.Minute,
		UdpMTU: 1197,
	}
	if scenario == "hysteria2-auto" {
		options.ReceiveBPS = 0
		options.IgnoreClientBandwidth = true
		options.UDPDisabled = true
	}
	if mode == "salamander" {
		options.SalamanderPassword = "\x00fixture\xff"
	}
	service, err := hysteria2.NewService[string](options)
	check(err)
	service.UpdateUsers([]string{"fixture"}, []string{"fixture-password"})
	check(service.Start(socket))
	defer service.Close()
	fmt.Println(socket.LocalAddr())
	fmt.Println(hex.EncodeToString(tlsConfig.Certificates[0].Certificate[0]))
	<-time.After(time.Minute)
}

type hysteria2Echo struct{}

func (hysteria2Echo) NewConnection(_ context.Context, conn net.Conn, metadata M.Metadata) error {
	target := metadata.Destination.String()
	if target == "reject.invalid:443" {
		return N.ReportHandshakeFailure(conn, errors.New("fixture rejected destination"))
	}
	if err := N.ReportHandshakeSuccess(conn); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(conn, target); err != nil {
		return err
	}
	_, err := io.Copy(conn, conn)
	return err
}

func (hysteria2Echo) NewPacketConnection(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
	defer conn.Close()
	waiter, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		return errors.New("Hysteria 2 service did not provide a packet reader")
	}
	waiter.InitializeReadWaiter(N.ReadWaitOptions{})
	for {
		packet, destination, err := waiter.WaitReadPacket()
		if err != nil {
			return err
		}
		if err := conn.WritePacket(packet, destination); err != nil {
			return err
		}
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
	if !authenticate(ctx, conn) {
		return
	}
	var streams sync.WaitGroup
	for range 4 {
		stream, err := conn.AcceptStream(ctx)
		check(err)
		deadline, _ := ctx.Deadline()
		check(stream.SetDeadline(deadline))
		streams.Go(func() { echoTCP(stream) })
	}
	streams.Wait()
	waitClosed(ctx, conn)
}

func authenticate(ctx context.Context, conn *quic.Conn) bool {
	control, err := conn.AcceptStream(ctx)
	check(err)
	deadline, _ := ctx.Deadline()
	check(control.SetDeadline(deadline))
	hello, err := core.ReadClientHello(control)
	check(err)
	if hello.SendBPS != 75_000_000 || hello.RecvBPS != 120_000_000 {
		panic(fmt.Sprintf("unexpected Hysteria rates %d/%d", hello.SendBPS, hello.RecvBPS))
	}
	expectedAuth := []byte{'h', 0, 255}
	if value := os.Getenv("MAHORO_HYSTERIA_AUTH"); value != "" {
		expectedAuth = []byte(value)
	}
	if !bytes.Equal(hello.Auth, expectedAuth) {
		check(core.WriteServerHello(control, core.ServerHello{Message: "invalid fixture credentials"}))
		waitClosed(ctx, conn)
		var closed *quic.ApplicationError
		if !errors.As(context.Cause(conn.Context()), &closed) ||
			closed.ErrorCode != 2 || closed.ErrorMessage != "auth error" {
			panic(fmt.Sprintf("unexpected auth close: %v", context.Cause(conn.Context())))
		}
		return false
	}
	check(core.WriteServerHello(control, core.ServerHello{
		OK: true, SendBPS: 93_000_000, RecvBPS: 64_000_000, Message: "welcome",
	}))
	return true
}

func serveOutbound(listener *quic.Listener) {
	for id := 1; ; id++ {
		conn, err := listener.Accept(context.Background())
		check(err)
		go proxyConnection(conn, id)
	}
}

func proxyConnection(conn *quic.Conn, id int) {
	ctx, cancel := context.WithTimeout(conn.Context(), 10*time.Second)
	defer cancel()
	if !authenticate(ctx, conn) {
		return
	}
	state := conn.ConnectionState().TLS
	fmt.Printf("authenticated %d %s %t %d\n", id, state.ServerName, state.ECHAccepted, len(state.PeerCertificates))
	go func() {
		for {
			wire, err := conn.ReceiveDatagram(conn.Context())
			if err != nil {
				return
			}
			if err := conn.SendDatagram(wire); err != nil {
				fmt.Fprintf(os.Stderr, "echo Hysteria datagram: %v\n", err)
				return
			}
		}
	}()
	var nextID uint32 = 1
	for {
		stream, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go handleProxyStream(conn, stream, nextID)
		nextID++
	}
}

func handleProxyStream(conn *quic.Conn, stream *quic.Stream, id uint32) {
	defer stream.Close()
	request, err := core.ReadClientRequest(stream)
	if err != nil {
		return
	}
	if request.UDP {
		if request.Host != "" || request.Port != 0 {
			panic("unexpected target in Hysteria UDP association request")
		}
		if core.WriteServerResponse(stream, core.ServerResponse{OK: true, UDPSessionID: id}) == nil {
			io.Copy(io.Discard, stream)
		}
		return
	}
	if request.Host == "reconnect.example" {
		if core.WriteServerResponse(stream, core.ServerResponse{OK: true}) == nil {
			stream.Write([]byte("reconnect"))
			stream.Close()
			time.AfterFunc(100*time.Millisecond, func() { conn.CloseWithError(0, "fixture reconnect") })
		}
		return
	}
	if request.Host != "echo.example" || request.Port != 8080 {
		core.WriteServerResponse(stream, core.ServerResponse{Message: "unexpected Hysteria target"})
		return
	}
	if core.WriteServerResponse(stream, core.ServerResponse{OK: true}) == nil {
		io.Copy(stream, stream)
	}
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

func acceptUDP(ctx context.Context, conn *quic.Conn, id uint32) *quic.Stream {
	stream, err := conn.AcceptStream(ctx)
	check(err)
	deadline, _ := ctx.Deadline()
	check(stream.SetDeadline(deadline))
	request, err := core.ReadClientRequest(stream)
	check(err)
	if !request.UDP || request.Host != "" || request.Port != 0 {
		panic(fmt.Sprintf("unexpected Hysteria UDP request %+v", request))
	}
	check(core.WriteServerResponse(stream, core.ServerResponse{OK: true, UDPSessionID: id}))
	return stream
}

type fragment struct {
	wire                   []byte
	session                uint32
	host                   string
	port                   uint16
	message                uint16
	index, count           int
	payload, messageOffset int
}

func receiveFragment(ctx context.Context, conn *quic.Conn) fragment {
	wire, err := conn.ReceiveDatagram(ctx)
	check(err)
	if len(wire) < 14 {
		panic("short Hysteria UDP header")
	}
	endHost := 6 + int(binary.BigEndian.Uint16(wire[4:6]))
	payload := len(wire) - endHost - 8
	if payload < 0 || int(binary.BigEndian.Uint16(wire[endHost+6:endHost+8])) != payload {
		panic("invalid Hysteria UDP payload length")
	}
	return fragment{
		wire: wire, session: binary.BigEndian.Uint32(wire[:4]), host: string(wire[6:endHost]),
		port: binary.BigEndian.Uint16(wire[endHost:]), message: binary.BigEndian.Uint16(wire[endHost+2:]),
		index: int(wire[endHost+4]), count: int(wire[endHost+5]),
		payload: payload, messageOffset: endHost + 2,
	}
}

func serveUDP(ctx context.Context, conn *quic.Conn) {
	if !authenticate(ctx, conn) {
		return
	}
	const aID, bID = 0xc0010001, 0xfa230002
	a := acceptUDP(ctx, conn, aID)
	b := acceptUDP(ctx, conn, bID)
	empty := receiveFragment(ctx, conn)
	if empty.session != aID || empty.host != "empty.example" || empty.port != 9999 ||
		empty.payload != 0 || empty.count != 1 || empty.index != 0 || empty.message != 0 {
		panic(fmt.Sprintf("unexpected empty UDP datagram %+v", empty))
	}
	check(conn.SendDatagram(empty.wire))

	expected := map[uint32]string{aID: "a.example", bID: "2001:db8::8"}
	replies := map[uint32][][]byte{}
	for range 2 {
		first := receiveFragment(ctx, conn)
		host, ok := expected[first.session]
		if !ok || len(replies[first.session]) != 0 || first.host != host ||
			first.port != 5353 || first.index != 0 || first.count <= 1 || first.message == 0 {
			panic("unexpected first Hysteria UDP fragment")
		}
		data := make([]byte, 0, 24*1024)
		part := first
		for index := range first.count {
			if index != 0 {
				part = receiveFragment(ctx, conn)
			}
			if part.session != first.session || part.host != host || part.port != 5353 ||
				part.index != index || part.count != first.count || part.message != first.message {
				panic("unexpected Hysteria UDP fragment")
			}
			data = append(data, part.wire[len(part.wire)-part.payload:]...)
		}
		if len(data) != 24*1024 {
			panic(fmt.Sprintf("expected 24 KiB UDP datagram, got %d bytes", len(data)))
		}
		replies[first.session] = replyFragments(first, data)
	}
	for _, id := range []uint32{aID, bID} {
		check(conn.SendDatagram(replies[id][0]))
	}
	for index := 0; index < max(len(replies[aID]), len(replies[bID])); index++ {
		for _, id := range []uint32{aID, bID} {
			if index < len(replies[id]) {
				check(conn.SendDatagram(replies[id][index]))
			}
		}
	}

	var one [1]byte
	if n, err := a.Read(one[:]); n != 0 || err != io.EOF {
		panic(fmt.Sprintf("expected a FIN from the closed UDP association, got %d bytes and %v", n, err))
	}
	a.CancelWrite(0)
	check(b.Close())
	acceptUDP(ctx, conn, aID)
	packet := receiveFragment(ctx, conn)
	if packet.session != aID || packet.count != 1 || packet.payload != 3 {
		panic("unexpected packet on the reopened association")
	}
	check(conn.SendDatagram(packet.wire))
	waitClosed(ctx, conn)
}

func replyFragments(first fragment, data []byte) [][]byte {
	// The two speakers can probe different MTUs. Use a server-side fragment
	// size and send in reverse order, with the same message ID on both routes.
	const size = 800
	count := (len(data) + size - 1) / size
	reply := make([][]byte, count)
	offset := first.messageOffset
	for index := range count {
		part := data[index*size : min((index+1)*size, len(data))]
		wire := append(bytes.Clone(first.wire[:offset+6]), part...)
		binary.BigEndian.PutUint16(wire[offset:], 0x55)
		wire[offset+2], wire[offset+3] = byte(index), byte(count)
		binary.BigEndian.PutUint16(wire[offset+4:], uint16(len(part)))
		reply[count-index-1] = wire
	}
	return reply
}

func waitClosed(ctx context.Context, conn *quic.Conn) {
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
		panic(ctx.Err())
	}
}
