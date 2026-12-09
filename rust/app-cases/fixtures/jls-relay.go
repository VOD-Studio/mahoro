// Terminates loopback JLS before forwarding to a plaintext transport fixture.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/jls"
)

func main() {
	upstream, cover, alpn := os.Args[1], os.Args[2], os.Args[3]
	var dialer net.Dialer
	users := []jls.User{{Username: "outside", Password: "loopback-jls-password"}}
	config, err := jls.NewServerConfig("localhost", cover, users, []string{alpn}, 0, dialer.DialContext)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port,
	}); err != nil {
		log.Fatal(err)
	}
	for {
		client, err := listener.AcceptTCP()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			stream, err := jls.Server(ctx, client, config)
			cancel()
			if err != nil || stream == nil {
				return
			}
			defer stream.Close()
			backend, err := net.DialTimeout("tcp4", upstream, 5*time.Second)
			if err != nil {
				return
			}
			defer backend.Close()
			N.Relay(stream, backend)
		}()
	}
}
