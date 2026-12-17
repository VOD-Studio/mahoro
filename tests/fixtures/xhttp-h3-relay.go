// Serves the reference XHTTP handler over HTTP/3, and over TLS HTTP/2 and HTTP/1.1, and
// relays each XHTTP connection to a TCP backend such as a plain VLESS listener. Mihomo has no
// HTTP/3 XHTTP listener, so this lets HTTP/3 clients reach the reference server code.
//
// Usage: xhttp-h3-relay '{"backend":"127.0.0.1:N","cert":"server.pem","key":"server.key","config":{"Path":"/h3"}}'
//
// Prints {"event":"ready","udp":P,"tcp":Q} once listening, then one "request" event per request.
package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"sync"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/transport/xhttp"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

type options struct {
	Backend string       `json:"backend"`
	Cert    string       `json:"cert"`
	Key     string       `json:"key"`
	Config  xhttp.Config `json:"config"`
}

var (
	events   = json.NewEncoder(os.Stdout)
	eventsMu sync.Mutex
)

func emit(event map[string]any) {
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if err := events.Encode(event); err != nil {
		panic(err)
	}
}

// relay copies one XHTTP connection to the backend, passing half-closes through.
func relay(conn net.Conn, backend string) {
	defer conn.Close()
	upstream, err := net.Dial("tcp", backend)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, conn)
		_ = upstream.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, upstream)
	_ = conn.Close()
	<-done
}

func main() {
	var opts options
	if err := json.Unmarshal([]byte(os.Args[1]), &opts); err != nil {
		panic(err)
	}
	handler, err := xhttp.NewServerHandler(xhttp.ServerOption{
		Config:      opts.Config,
		ConnHandler: func(conn net.Conn) { relay(conn, opts.Backend) },
	})
	if err != nil {
		panic(err)
	}
	logged := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		emit(map[string]any{
			"event":          "request",
			"proto":          r.Proto,
			"method":         r.Method,
			"path":           r.URL.Path,
			"acceptEncoding": r.Header.Get("Accept-Encoding"),
			"contentLength":  r.ContentLength,
		})
		handler.ServeHTTP(w, r)
	})
	certificate, err := tls.LoadX509KeyPair(opts.Cert, opts.Key)
	if err != nil {
		panic(err)
	}

	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	quicServer := &http3.Server{
		Handler:   logged,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{certificate}}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	tcpServer := &http.Server{
		Handler:   logged,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
	}
	emit(map[string]any{
		"event": "ready",
		"udp":   packets.LocalAddr().(*net.UDPAddr).Port,
		"tcp":   listener.Addr().(*net.TCPAddr).Port,
	})
	go func() { panic(tcpServer.ServeTLS(listener, "", "")) }()
	panic(quicServer.Serve(packets))
}
