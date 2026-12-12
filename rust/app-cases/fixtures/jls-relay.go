// Terminates loopback JLS, ShadowTLS or TLS before forwarding to a plaintext transport fixture.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"net"
	"os"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/jls"
	"github.com/metacubex/mihomo/transport/shadowtls"
)

func main() {
	username := flag.String("username", "outside", "authorized user")
	password := flag.String("password", "loopback-jls-password", "relay password")
	sni := flag.String("sni", "localhost", "JLS server name")
	shadowVersion := flag.Int("shadow-version", 0, "ShadowTLS version")
	cert := flag.String("cert", "", "TLS certificate for a relay without JLS")
	key := flag.String("key", "", "TLS private key for a relay without JLS")
	flag.Parse()
	upstream, cover, alpn := flag.Arg(0), flag.Arg(1), flag.Arg(2)
	var accept func(context.Context, net.Conn) (net.Conn, error)
	switch {
	case *cert != "":
		certificate, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		config := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{alpn}}
		accept = func(ctx context.Context, conn net.Conn) (net.Conn, error) {
			stream := tls.Server(conn, config)
			return stream, stream.HandshakeContext(ctx)
		}
	case *shadowVersion != 0:
		var dialer net.Dialer
		handshake := shadowtls.HandshakeConfig{Server: cover, DialContext: dialer.DialContext}
		users := []shadowtls.User{{Name: *username, Password: *password}}
		config, err := shadowtls.NewServerConfig(*shadowVersion, *password, users, handshake, nil,
			*shadowVersion == 3, shadowtls.WildcardSNIOff)
		if err != nil {
			log.Fatal(err)
		}
		accept = func(ctx context.Context, conn net.Conn) (net.Conn, error) {
			return shadowtls.Server(ctx, conn, config)
		}
	default:
		var dialer net.Dialer
		users := []jls.User{{Username: *username, Password: *password}}
		config, err := jls.NewServerConfig(*sni, cover, users, []string{alpn}, 0, dialer.DialContext)
		if err != nil {
			log.Fatal(err)
		}
		accept = func(ctx context.Context, conn net.Conn) (net.Conn, error) {
			return jls.Server(ctx, conn, config)
		}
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
			stream, err := accept(ctx, client)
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
