// A TLS echo cover for the VLESS Restls replay. It reports the protocol and
// ALPN selected during each real handshake.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"

	"github.com/metacubex/tls"
)

func main() {
	cert := flag.String("cert", "", "TLS certificate")
	key := flag.String("key", "", "TLS private key")
	legacy := flag.Bool("tls12", false, "require TLS 1.2")
	alpn := flag.String("alpn", "http/1.1", "selected cover ALPN")
	flag.Parse()
	identity, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	version := uint16(tls.VersionTLS13)
	if *legacy {
		version = tls.VersionTLS12
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{identity},
		MinVersion:   version, MaxVersion: version,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{*alpn},
		// The carrier replay checks full ClientHellos on each traffic attempt.
		SessionTicketsDisabled: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(listener.Addr().String())
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go echo(conn)
	}
}

func echo(conn net.Conn) {
	stream := conn.(*tls.Conn)
	defer stream.Close()
	if err := stream.Handshake(); err != nil {
		return
	}
	state := stream.ConnectionState()
	fmt.Printf("%x %s\n", state.Version, state.NegotiatedProtocol)
	_, _ = io.Copy(stream, stream)
}
