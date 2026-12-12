// Unwraps pinned Restls before a local HTTP carrier relay.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/restls"
)

func main() {
	cover := flag.String("cover", "", "local TLS cover address")
	upstream := flag.String("upstream", "", "local HTTP carrier relay")
	password := flag.String("password", "", "test Restls password")
	script := flag.String("script", "", "test Restls record script")
	flag.Parse()
	config := &restls.ServerConfig{
		ServerHostname: *cover,
		Password:       *password,
		RestlsScript:   *script,
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(listener.Addr())
	for {
		carrier, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go relay(carrier, *upstream, config)
	}
}

func relay(carrier net.Conn, upstream string, config *restls.ServerConfig) {
	stream, err := restls.Server(context.Background(), carrier, config)
	if err != nil {
		return
	}
	backend, err := net.Dial("tcp4", upstream)
	if err != nil {
		stream.Close()
		return
	}
	N.Relay(stream, backend)
}
