// Exercise concurrent TrustTunnel requests through the pinned HTTP/3 client.
package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/tls"
)

type parameters chan qlog.ParametersSet

func (p parameters) AddProducer() qlogwriter.Recorder { return p }
func (parameters) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (parameters) Close() error                       { return nil }
func (p parameters) RecordEvent(event qlogwriter.Event) {
	if params, ok := event.(qlog.ParametersSet); ok && params.Initiator == qlog.InitiatorRemote && !params.Restore {
		select {
		case p <- params:
		default:
		}
	}
}

func connect(ctx context.Context, client *http3.ClientConn, address, host, auth string) (*http3.RequestStream, error) {
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	until, _ := ctx.Deadline()
	if err := stream.SetDeadline(until); err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: address},
		Host: host, Header: http.Header{"Proxy-Authorization": []string{auth}},
	}
	if err := stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	return stream, nil
}

func checkStatus(stream *http3.RequestStream, expected int) error {
	res, err := stream.ReadResponse()
	if err != nil {
		return err
	}
	if res.StatusCode != expected {
		return fmt.Errorf("stream %d: expected %d, received %d", stream.StreamID(), expected, res.StatusCode)
	}
	return nil
}

func checkConcurrency(ctx context.Context, config *tls.Config, address, banner, auth string) error {
	params := make(parameters, 1)
	conn, err := quic.DialAddr(ctx, address, config, &quic.Config{
		Versions: []quic.Version{quic.Version1},
		Tracer:   func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return params },
	})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	if len(config.EncryptedClientHelloConfigList) > 0 && !conn.ConnectionState().TLS.ECHAccepted {
		return errors.New("initial QUIC handshake did not accept ECH")
	}
	select {
	case p := <-params:
		if p.InitialMaxStreamsBidi != 1<<60 || p.InitialMaxStreamsUni != 100 || p.MaxIdleTimeout != 74*time.Second ||
			p.InitialMaxData != 3<<20 || p.InitialMaxStreamDataBidiLocal != 2<<20 ||
			p.InitialMaxStreamDataBidiRemote != 2<<20 || p.InitialMaxStreamDataUni != 2<<20 {
			return fmt.Errorf("unexpected transport parameters: %+v", p)
		}
	default:
		return errors.New("missing remote transport parameters")
	}

	const count = 1025
	client := (&http3.Transport{}).NewClientConn(conn)
	requests := make([]*http3.RequestStream, count)
	for i := range requests {
		host := "_udp2" // These stay open waiting for the first datagram.
		if i == 0 || i == count-1 {
			host = banner
		}
		requests[i], err = connect(ctx, client, address, host, auth)
		if err != nil {
			return fmt.Errorf("opening request %d: %w", i, err)
		}
	}
	for _, stream := range requests {
		if err := checkStatus(stream, http.StatusOK); err != nil {
			return err
		}
		select {
		case <-stream.Context().Done():
			return fmt.Errorf("stream %d closed too early", stream.StreamID())
		default:
		}
	}
	for _, stream := range []*http3.RequestStream{requests[count-1], requests[0]} {
		marker := fmt.Sprintf("stream %d", stream.StreamID())
		if _, err := io.WriteString(stream, marker); err != nil {
			return err
		}
		expected := "SSH-2.0-VISION-TEST\r\nOK:" + marker
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != expected {
			return fmt.Errorf("echo %q: %q, %v", marker, got, err)
		}
	}
	fmt.Println("QUIC stream credit 2^60/100, 1025 concurrent CONNECT responses, first and last TCP echoes")
	return nil
}

type ticketCache struct {
	tls.ClientSessionCache
	issued chan struct{}
}

func (c ticketCache) Put(key string, session *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, session)
	if session != nil {
		select {
		case c.issued <- struct{}{}:
		default:
		}
	}
}

// Delay the server flight until CONNECT is in 0-RTT. Then hold all client
// handshake and 1-RTT writes until the HTTP status arrives. The server cannot
// have received the client's Finished when it processes the request.
type flightGate struct {
	net.PacketConn
	ctx              context.Context
	request, release chan struct{}
	checksum         atomic.Pointer[qlog.DatagramPayloadChecksum]
	sent             sync.Once
	holding          atomic.Bool
}

func (g *flightGate) AddProducer() qlogwriter.Recorder { return gateRecorder{g} }
func (*flightGate) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }

type gateRecorder struct{ gate *flightGate }

func (gateRecorder) Close() error { return nil }
func (r gateRecorder) RecordEvent(event qlogwriter.Event) {
	packet, ok := event.(qlog.PacketSent)
	if !ok || packet.Header.PacketType != qlog.PacketType0RTT {
		return
	}
	for _, frame := range packet.Frames {
		if stream, ok := frame.Frame.(*qlog.StreamFrame); ok && stream.StreamID == 0 && stream.Length > 0 {
			r.gate.checksum.CompareAndSwap(nil, &packet.DatagramPayloadChecksum)
		}
	}
}

func (g *flightGate) ReadFrom(data []byte) (int, net.Addr, error) {
	n, addr, err := g.PacketConn.ReadFrom(data)
	if err == nil && !g.holding.Load() {
		select {
		case <-g.ctx.Done():
			return 0, nil, g.ctx.Err()
		case <-g.request:
			g.holding.Store(true)
		}
	}
	return n, addr, err
}

func (g *flightGate) WriteTo(data []byte, addr net.Addr) (int, error) {
	if g.holding.Load() {
		select {
		case <-g.ctx.Done():
			return 0, g.ctx.Err()
		case <-g.release:
		}
	}
	n, err := g.PacketConn.WriteTo(data, addr)
	// The tracer runs before queueing the packet. Wait for the actual socket
	// write, including when CONNECT shares a datagram with another packet.
	if checksum := g.checksum.Load(); err == nil && checksum != nil && *checksum == qlog.CalculateDatagramPayloadChecksum(data) {
		g.sent.Do(func() { close(g.request) })
	}
	return n, err
}

func checkEarly(config *tls.Config, address, host, auth string, expected int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cache := ticketCache{tls.NewLRUClientSessionCache(1), make(chan struct{}, 1)}
	config = config.Clone()
	config.ClientSessionCache = cache
	cfg := &quic.Config{Versions: []quic.Version{quic.Version1}}
	seed, err := quic.DialAddr(ctx, address, config, cfg)
	if err != nil {
		return err
	}
	select {
	case <-cache.issued:
	case <-ctx.Done():
		seed.CloseWithError(0, "")
		return errors.New("no resumption ticket")
	}
	seed.CloseWithError(0, "")

	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer sock.Close()
	gate := &flightGate{PacketConn: sock, ctx: ctx, request: make(chan struct{}), release: make(chan struct{})}
	cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return gate }
	conn, err := quic.DialEarly(ctx, gate, seed.RemoteAddr(), config, cfg)
	if err != nil {
		close(gate.release)
		return err
	}
	defer conn.CloseWithError(0, "")
	release := sync.OnceFunc(func() { close(gate.release) })
	defer release()
	client := (&http3.Transport{}).NewClientConn(conn)
	request, err := connect(ctx, client, address, host, auth)
	if err != nil {
		return err
	}
	if err := checkStatus(request, expected); err != nil {
		return fmt.Errorf("0-RTT CONNECT %s before client Finished (flight held: %t): %w", host, gate.holding.Load(), err)
	}
	if state := conn.ConnectionState(); !state.Used0RTT || !state.TLS.DidResume || !gate.holding.Load() {
		return errors.New("CONNECT was not carried in an accepted 0-RTT flight")
	}
	if len(config.EncryptedClientHelloConfigList) > 0 && !conn.ConnectionState().TLS.ECHAccepted {
		return errors.New("resumed QUIC handshake did not accept ECH")
	}
	if host != "_check" {
		banner := "SSH-2.0-VISION-TEST\r\n"
		data := make([]byte, len(banner))
		if _, err := io.ReadFull(request, data); err != nil || string(data) != banner {
			return fmt.Errorf("server-first data before client Finished: %q, %v", data, err)
		}
	}
	release()
	if host != "_check" {
		if _, err := io.WriteString(request, "after"); err != nil {
			return err
		}
		data := make([]byte, len("OK:after"))
		if _, err := io.ReadFull(request, data); err != nil || string(data) != "OK:after" {
			return fmt.Errorf("continued echo after client Finished: %q, %v", data, err)
		}
	}
	request.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
	next, err := connect(ctx, client, address, "_check", auth)
	if err != nil {
		return err
	}
	if err := checkStatus(next, expected); err != nil {
		return fmt.Errorf("1-RTT CONNECT: %w", err)
	}
	fmt.Printf("resumed QUIC, CONNECT %s returned %d before client Finished, then _check returned %d\n", host, expected, expected)
	next.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
	return nil
}

func checkClientCertificateRequired(config *tls.Config, address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, address, config, &quic.Config{Versions: []quic.Version{quic.Version1}})
	if err == nil {
		defer conn.CloseWithError(0, "")
		// The client may consider its handshake complete before the server
		// has verified the returned Certificate message.
		select {
		case <-conn.Context().Done():
			err = context.Cause(conn.Context())
		case <-ctx.Done():
			return errors.New("server failed to require a client certificate")
		}
	}
	var failure *quic.TransportError
	const certificateRequired = 0x100 + 116
	if !errors.As(err, &failure) || !failure.Remote || failure.ErrorCode != certificateRequired {
		return fmt.Errorf("expected a remote certificate_required alert, got %v", err)
	}
	fmt.Println("missing client certificate rejected by QUIC server")
	return nil
}

func run(address, sni, certificate, banner string, identity []string) error {
	pem, err := os.ReadFile(certificate)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid fixture certificate")
	}
	config := &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: []string{"h3"}}
	if encoded := os.Getenv("TRUSTTUNNEL_ECH_CONFIG"); encoded != "" {
		config.MinVersion = tls.VersionTLS13
		config.EncryptedClientHelloConfigList, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return err
		}
	}
	if len(identity) != 0 {
		if err := checkClientCertificateRequired(config, address); err != nil {
			return err
		}
		cert, err := tls.LoadX509KeyPair(identity[0], identity[1])
		if err != nil {
			return err
		}
		config.Certificates = []tls.Certificate{cert}
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-test-password"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := checkConcurrency(ctx, config, address, banner, auth); err != nil {
		return err
	}
	for _, host := range []string{"_check", banner} {
		if err := checkEarly(config, address, host, auth, http.StatusOK); err != nil {
			return err
		}
	}
	return checkEarly(config, address, "_check", "", http.StatusProxyAuthRequired)
}

func main() {
	if len(os.Args) != 5 && len(os.Args) != 7 {
		fmt.Fprintln(os.Stderr, "usage: trusttunnel-quic-streams endpoint sni certificate banner [client-cert client-key]")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
