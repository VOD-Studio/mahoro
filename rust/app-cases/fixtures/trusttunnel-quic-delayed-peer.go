// An authenticated HTTP/3 peer that waits for application data before replying.
package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

func main() {
	certificate, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer socket.Close()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-test-password"))
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
		Handler: http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
			if request.Header.Get("Proxy-Authorization") != auth {
				output.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
			if request.Method != http.MethodConnect || request.Host != "127.0.0.1:14000" {
				output.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			defer request.Body.Close()
			payload := make([]byte, 32*1024)
			if _, err := io.ReadFull(request.Body, payload); err != nil {
				output.WriteHeader(http.StatusBadRequest)
				return
			}
			output.WriteHeader(http.StatusOK)
			_, _ = output.Write(payload)
		}),
	}
	defer server.Close()
	go func() { _ = server.Serve(socket) }()
	fmt.Println(socket.LocalAddr().(*net.UDPAddr).Port)
	_, _ = io.Copy(io.Discard, os.Stdin)
}
