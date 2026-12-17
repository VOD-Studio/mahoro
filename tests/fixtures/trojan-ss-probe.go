// Bridges a raw loopback test client to mihomo's Shadowsocks stream cipher.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"os"

	"github.com/metacubex/mihomo/transport/shadowsocks/core"
)

func main() {
	cipher, err := core.PickCipher(os.Args[2], nil, os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port,
	}); err != nil {
		log.Fatal(err)
	}
	for {
		peer, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer peer.Close()
			back, err := net.Dial("tcp", os.Args[1])
			if err != nil {
				return
			}
			defer back.Close()
			stream := cipher.StreamConn(back)
			go func() {
				io.Copy(stream, peer)
				back.Close()
			}()
			io.Copy(peer, stream)
		}()
	}
}
