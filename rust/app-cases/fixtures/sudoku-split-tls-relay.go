// Terminates fixture HTTPS and forwards Sudoku split requests to a plain listener.
package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: relay backend-address cert.pem key.pem")
	}
	backend := &url.URL{Scheme: "http", Host: os.Args[1]}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}

	events := json.NewEncoder(os.Stdout)
	var mu sync.Mutex
	emit := func(event map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if err := events.Encode(event); err != nil {
			log.Print(err)
		}
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(backend)
			request.Out.Host = request.In.Host
		},
		Transport:     &http.Transport{DisableCompression: true},
		FlushInterval: -1,
	}
	server := &http.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		},
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			emit(map[string]any{
				"event":     "request",
				"alpn":      r.TLS.NegotiatedProtocol,
				"http":      r.Proto,
				"sni":       r.TLS.ServerName,
				"authority": r.Host,
				"method":    r.Method,
				"target":    r.URL.RequestURI(),
				"mode":      r.Header.Get("X-Sudoku-Tunnel"),
			})
			if r.TLS.NegotiatedProtocol != "h2" || r.ProtoMajor != 2 {
				http.Error(w, "fixture requires HTTP/2", http.StatusHTTPVersionNotSupported)
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	log.Fatal(server.ServeTLS(listener, os.Args[2], os.Args[3]))
}
