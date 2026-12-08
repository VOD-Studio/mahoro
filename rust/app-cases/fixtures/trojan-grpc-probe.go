// Connects raw test clients to one reference Gun transport.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"sync"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/transport/gun"
	"github.com/metacubex/mihomo/transport/vmess"
)

func main() {
	target := flag.String("target", "", "listener address")
	service := flag.String("service", "", "gRPC service or path")
	secure := flag.Bool("tls", false, "use TLS")
	echConfig := flag.String("ech-config", "", "base64 ECH configuration")
	method := flag.String("method", "", "probe one HTTP/2 request and print the response")
	content := flag.String("content", "application/grpc", "request content type for HTTP/2 probe")
	flag.Parse()

	var tlsConfig *vmess.TLSConfig
	if *secure {
		tlsConfig = &vmess.TLSConfig{
			Host: "localhost", SkipCertVerify: true, NextProtos: []string{"h2"},
		}
		if *echConfig != "" {
			config, err := base64.StdEncoding.DecodeString(*echConfig)
			if err != nil {
				log.Fatal(err)
			}
			tlsConfig.ECH = &ech.Config{
				GetEncryptedClientHelloConfigList: func(context.Context, string) ([]byte, error) {
					return config, nil
				},
			}
		}
	}
	if *method != "" {
		request(*target, *service, *method, *content, tlsConfig)
		return
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	events := json.NewEncoder(os.Stdout)
	var eventsLock sync.Mutex
	emit := func(event map[string]any) {
		eventsLock.Lock()
		defer eventsLock.Unlock()
		if err := events.Encode(event); err != nil {
			log.Fatal(err)
		}
	}

	transport := gun.NewTransport(
		func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", *target)
			if err == nil {
				emit(map[string]any{"event": "transport", "port": conn.LocalAddr().(*net.TCPAddr).Port})
			}
			return conn, err
		},
		tlsConfig,
		&gun.Config{Host: "localhost", ServiceName: *service},
	)
	defer transport.Close()
	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	for {
		front, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer front.Close()
			back, err := transport.Dial()
			if err != nil {
				return
			}
			defer back.Close()
			go func() {
				io.Copy(back, front)
				back.Close()
			}()
			io.Copy(front, back)
		}()
	}
}

func request(target, service, method, content string, config *vmess.TLSConfig) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		Protocols: protocols,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
			if err != nil || config == nil {
				return conn, err
			}
			secured, err := vmess.StreamTLSConn(ctx, conn, config)
			if err != nil {
				conn.Close()
			}
			return secured, err
		},
	}
	req, err := http.NewRequest(method, "https://localhost"+gun.ServiceNameToPath(service), nil)
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", content)
	response, err := transport.RoundTrip(req)
	if err != nil {
		log.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		log.Fatal(err)
	}
	err = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"status": response.StatusCode, "http": response.Proto,
		"content": response.Header.Get("Content-Type"), "body": string(body),
	})
	if err != nil {
		log.Fatal(err)
	}
}
