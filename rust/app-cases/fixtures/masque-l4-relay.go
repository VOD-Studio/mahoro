package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

type connectionKey struct{}
type connection struct {
	id   uint64
	quic *quic.Conn
}

func main() {
	cert := flag.String("cert", "", "relay certificate")
	key := flag.String("key", "", "relay private key")
	client := flag.String("client-spki", "", "required client public key in DER")
	sni := flag.String("sni", "consumer-masque-proxy.cloudflareclient.com", "expected TLS server name")
	resetPort := flag.Uint("reset-port", 0, "close the connection on a CONNECT to this port")
	gzipPort := flag.Uint("gzip-port", 0, "compress responses for this target port")
	flag.Parse()
	identity, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	spki, err := os.ReadFile(*client)
	if err != nil {
		log.Fatal(err)
	}
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	var connections atomic.Uint64
	var resetDone atomic.Bool
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{identity},
			ClientAuth:   tls.RequireAnyClientCert,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) != 1 {
					return errors.New("expected one client certificate")
				}
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) {
					return errors.New("unexpected client public key")
				}
				return nil
			},
		}),
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, connection{connections.Add(1), conn})
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target, err := netip.ParseAddrPort(r.Host)
			if err != nil || !target.Addr().IsLoopback() || r.Method != http.MethodConnect ||
				r.Proto != "HTTP/3.0" || r.URL.Path != "" || r.URL.Scheme != "" ||
				r.TLS.ServerName != *sni || r.Header.Get("User-Agent") != "quic-go HTTP/3" ||
				r.Header.Get("Accept-Encoding") != "gzip" || r.Header.Get("Content-Length") != "" {
				log.Printf("unexpected CONNECT: method=%s proto=%s URL=%+v SNI=%s headers=%v", r.Method, r.Proto, r.URL, r.TLS.ServerName, r.Header)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			conn := r.Context().Value(connectionKey{}).(connection)
			emit(map[string]any{"event": "connect", "target": r.Host, "conn": conn.id})
			if uint(target.Port()) == *resetPort {
				if resetDone.CompareAndSwap(false, true) {
					_ = conn.quic.CloseWithError(0, "restart test")
				} else {
					w.WriteHeader(http.StatusForbidden)
				}
				return
			}
			backend, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", r.Host)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			defer backend.Close()
			flush := w.(http.Flusher).Flush
			var writer io.Writer = flushWriter{w, flush}
			if uint(target.Port()) == *gzipPort {
				w.Header().Set("Content-Encoding", "gzip")
				compressed := gzip.NewWriter(writer)
				defer compressed.Close()
				writer = flushWriter{compressed, func() { _ = compressed.Flush() }}
			}
			// A CONNECT response with any 2xx code can establish the tunnel.
			w.WriteHeader(http.StatusAccepted)
			flush()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(backend, r.Body)
				_ = backend.(*net.TCPConn).CloseWrite()
			}()
			_, _ = io.Copy(writer, backend)
			_ = backend.Close()
			_ = r.Body.Close()
			<-done
		}),
	}
	emit(map[string]any{"event": "ready", "port": packets.LocalAddr().(*net.UDPAddr).Port})
	log.Fatal(server.Serve(packets))
}

type flushWriter struct {
	io.Writer
	flush func()
}

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.flush()
	return n, err
}

func emit(event map[string]any) {
	if err := json.NewEncoder(os.Stdout).Encode(event); err != nil {
		log.Print(err)
	}
}
