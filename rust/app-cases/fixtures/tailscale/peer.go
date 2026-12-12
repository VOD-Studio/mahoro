package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/tsnet"
)

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: peer state-dir control-url hostname local-key-file")
	}
	key, err := os.ReadFile(os.Args[4])
	if err != nil {
		log.Fatal(err)
	}
	envknob.SetNoLogsNoSupport()
	server := &tsnet.Server{
		Dir: os.Args[1], ControlURL: os.Args[2], Hostname: os.Args[3],
		AuthKey: strings.TrimSpace(string(key)),
		Logf:    func(string, ...any) {},
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if _, err := server.Up(ctx); err != nil {
		log.Fatal(err)
	}
	v4, v6 := server.TailscaleIPs()
	tcp, err := server.Listen("tcp", ":0")
	if err != nil {
		log.Fatal(err)
	}
	defer tcp.Close()
	udp, err := server.ListenPacket("udp", net.JoinHostPort(v4.String(), "0"))
	if err != nil {
		log.Fatal(err)
	}
	defer udp.Close()
	result := map[string]string{
		"host": os.Args[3], "ipv4": v4.String(), "ipv6": v6.String(),
		"tcp": tcp.Addr().String(), "udp": udp.LocalAddr().String(),
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			stream, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				if _, err := io.Copy(stream, stream); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}()
		}
	}()
	payload := make([]byte, 4096)
	for {
		n, from, err := udp.ReadFrom(payload)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := udp.WriteTo(payload[:n], from); err != nil {
			log.Fatal(err)
		}
	}
}
