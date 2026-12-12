// A local TrustTunnel fixture using the pinned service and its ICMP framing.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/metacubex/mihomo/transport/trusttunnel"
	"github.com/metacubex/sing/common/logger"
	"github.com/metacubex/tls"
)

type echo struct{}

func (echo) NewICMPConnection(_ context.Context, connection *trusttunnel.IcmpConn) {
	defer connection.Close()
	for {
		id, destination, sequence, ttl, size, err := connection.ReadPingRequest()
		if err != nil {
			return
		}
		if ttl != 64 || size != 256 || id != 0x1234 {
			return
		}
		var echoReply uint8
		if destination.Is6() {
			echoReply = 129
		}
		if err := connection.WritePingResponse(id, destination, echoReply, 0, sequence); err != nil {
			return
		}
	}
}

func main() {
	certificate, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	service := trusttunnel.NewService(trusttunnel.ServiceOptions{
		Ctx:         context.Background(),
		Logger:      logger.NOP(),
		ICMPHandler: echo{},
	})
	service.UpdateUsers(map[string]string{"fixture": "local-test-password"})
	if err := service.Start(tcp, nil, nil); err != nil {
		panic(err)
	}
	if err := service.Start(nil, udp, &tls.Config{Certificates: []tls.Certificate{certificate}}); err != nil {
		panic(err)
	}
	defer service.Close()
	fmt.Println(tcp.Addr(), udp.LocalAddr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}
