// Bridges one HTTP/2 request body to a local VMess or VLESS listener.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/transport/gun"
	"github.com/metacubex/tls"
)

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

func certificate() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tunnel-sni.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"tunnel-sni.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		panic(err)
	}
	return pair
}

type gunEnvelopeWriter struct{ http.ResponseWriter }

func (w gunEnvelopeWriter) Write(frame []byte) (int, error) {
	// Gun reads the varint following these six bytes, independently of the envelope.
	prefix := []byte{0, 0, 0, 0, 0, 0x0a}
	testFrame := append(prefix, frame[len(prefix):]...)
	return w.ResponseWriter.Write(testFrame)
}

func (w gunEnvelopeWriter) Flush() { w.ResponseWriter.(http.Flusher).Flush() }

func relay(upstream *net.TCPAddr, grpc, encryptedUpstream bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		event := map[string]any{
			"event":          "request",
			"authority":      r.Host,
			"method":         r.Method,
			"path":           r.URL.EscapedPath(),
			"query":          r.URL.RawQuery,
			"http":           r.Proto,
			"acceptEncoding": r.Header.Get("Accept-Encoding"),
			"userAgent":      r.UserAgent(),
			"contentType":    r.Header.Get("Content-Type"),
			"connection":     r.RemoteAddr,
			"sni":            "",
		}
		if r.TLS != nil {
			event["sni"] = r.TLS.ServerName
		}
		emit(event)
		if r.URL.Path == "/non-ok" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if r.URL.Path == "/grpc-error" {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "7")
			w.WriteHeader(http.StatusOK)
			return
		}

		if grpc {
			if r.URL.Path == "/gun-payload-length" {
				w = gunEnvelopeWriter{w}
			}
			gun.NewServerHandler(gun.ServerOption{
				ServiceName: r.URL.Path,
				ConnHandler: func(front net.Conn) {
					back, err := net.DialTCP("tcp4", nil, upstream)
					if err != nil {
						return
					}
					defer back.Close()
					var backend io.ReadWriter = back
					if encryptedUpstream {
						backend = tls.Client(back, &tls.Config{InsecureSkipVerify: true})
					}
					go func() {
						io.Copy(backend, front)
						back.CloseWrite()
					}()
					io.Copy(front, backend)
				},
			}).ServeHTTP(w, r)
			return
		}

		back, err := net.DialTCP("tcp4", nil, upstream)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer back.Close()
		w.WriteHeader(http.StatusOK)
		flush := w.(http.Flusher)
		flush.Flush()
		go func() {
			io.Copy(back, r.Body)
			back.CloseWrite()
		}()
		var buffer [4096]byte
		for {
			n, err := back.Read(buffer[:])
			if n > 0 {
				if _, werr := w.Write(buffer[:n]); werr != nil {
					return
				}
				flush.Flush()
			}
			if err != nil {
				return
			}
		}
	}
}

func serve(upstream *net.TCPAddr, secure, grpc, encryptedUpstream bool) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(secure)
	protocols.SetUnencryptedHTTP2(!secure)
	server := &http.Server{
		Protocols: protocols,
		Handler:   relay(upstream, grpc, encryptedUpstream),
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	if value := os.Getenv("MAHORO_PARITY_H2_STREAM_LIMIT"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 {
			log.Fatalf("invalid peer stream limit %q", value)
		}
		server.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: limit}
	}
	if secure {
		server.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{certificate()},
			GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				if len(info.SupportedProtos) != 1 || info.SupportedProtos[0] != "h2" {
					return nil, fmt.Errorf("expected h2 ALPN, got %v", info.SupportedProtos)
				}
				return nil, nil
			},
		}
	}
	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	if secure {
		log.Fatal(server.ServeTLS(listener, "", ""))
	}
	log.Fatal(server.Serve(listener))
}

func main() {
	upstream, err := net.ResolveTCPAddr("tcp4", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	serve(upstream, os.Args[2] == "tls", len(os.Args) > 3, len(os.Args) > 4)
}
