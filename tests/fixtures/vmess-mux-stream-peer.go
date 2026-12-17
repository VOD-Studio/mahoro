package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"time"

	vmess "github.com/metacubex/sing-vmess"
	M "github.com/metacubex/sing/common/metadata"
)

func main() {
	address := flag.String("address", "", "loopback VMess listener")
	uuid := flag.String("uuid", "", "fixture UUID")
	flag.Parse()

	host, _, err := net.SplitHostPort(*address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("expected a loopback listener address")
	}
	upstream, err := net.DialTimeout("tcp", *address, 3*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer upstream.Close()
	if err := upstream.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		log.Fatal(err)
	}
	client, err := vmess.NewClient(*uuid, "aes-128-gcm", 0)
	if err != nil {
		log.Fatal(err)
	}
	packet, err := client.DialXUDPPacketConn(upstream, [8]byte{}, M.Socksaddr{})
	if err != nil {
		log.Fatal(err)
	}
	stream := packet.(*vmess.XUDPConn).Conn
	go func() {
		_, _ = io.Copy(stream, os.Stdin)
		_ = upstream.Close()
	}()
	if _, err := io.Copy(os.Stdout, stream); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatal(err)
	}
}
