// An authenticated TrustTunnel peer that records HTTP/2 and HTTP/3 health checks.
package main

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"

	"github.com/metacubex/http"
	quic "github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

type echoResponse struct{ http.ResponseWriter }

func (w echoResponse) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}

func main() {
	certPath, keyPath, protocol := os.Args[1], os.Args[2], os.Args[3]
	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-test-password"))
	var mu sync.Mutex
	checks := make(map[string]int)
	carriers := make(map[string]func())
	register := func(addr net.Addr, close func()) {
		_, port, err := net.SplitHostPort(addr.String())
		if err != nil {
			return
		}
		mu.Lock()
		carriers[port] = close
		mu.Unlock()
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("Proxy-Authorization") != authorization {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		defer r.Body.Close()
		_, port, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		switch r.Host {
		case "_check":
			if r.UserAgent() != runtime.GOOS {
				fmt.Printf("bad-user-agent %s %q\n", port, r.UserAgent())
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			checks[port]++
			attempt := checks[port]
			mu.Unlock()
			if attempt == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusOK)
			}
			if err := http.NewResponseController(w).Flush(); err == nil {
				fmt.Printf("check %s %d\n", port, attempt)
			}
		case "127.0.0.1:14000", "127.0.0.1:14001":
			output := echoResponse{w}
			w.WriteHeader(http.StatusOK)
			if _, err := fmt.Fprintf(output, "%05s", port); err == nil {
				_, _ = io.Copy(output, r.Body)
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	if protocol == "h3" {
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			panic(err)
		}
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		defer socket.Close()
		server := &http3.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
			Handler:   handler,
			ConnContext: func(ctx context.Context, connection *quic.Conn) context.Context {
				register(connection.RemoteAddr(), func() {
					_ = connection.CloseWithError(0, "test carrier closed")
				})
				return ctx
			},
		}
		defer server.Close()
		go func() { _ = server.Serve(socket) }()
		fmt.Println(socket.LocalAddr().(*net.UDPAddr).Port)
	} else {
		certificate, err := stdtls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			panic(err)
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		defer listener.Close()
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		protocols.SetUnencryptedHTTP2(true)
		server := &http.Server{
			Handler: handler, Protocols: protocols,
			ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
				register(connection.RemoteAddr(), func() { _ = connection.Close() })
				return ctx
			},
		}
		defer server.Close()
		go server.Serve(stdtls.NewListener(listener, &stdtls.Config{
			Certificates: []stdtls.Certificate{certificate},
		}))
		fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		mu.Lock()
		close := carriers[input.Text()]
		delete(carriers, input.Text())
		mu.Unlock()
		if close != nil {
			close()
		} else {
			fmt.Println("unknown-carrier", input.Text())
		}
	}
}
