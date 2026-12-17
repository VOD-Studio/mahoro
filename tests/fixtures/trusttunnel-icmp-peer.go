// A local TrustTunnel fixture using the pinned service and its ICMP framing.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/transport/trusttunnel"
	"github.com/metacubex/mihomo/transport/vmess"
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
	if os.Args[1] == "client" {
		if err := runClient(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			panic(err)
		}
		return
	}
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

func runClient(tcp, udp, certificate string) error {
	if err := ca.AddCertificate(certificate); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, endpoint := range []struct {
		address string
		quic    bool
	}{{tcp, false}, {udp, true}} {
		for _, password := range []string{"incorrect-password", "local-test-password"} {
			client, err := trusttunnel.NewClient(ctx, trusttunnel.ClientOptions{
				Dialer:      dialer.NewDialer(),
				DialOptions: func() []dialer.Option { return nil },
				Server:      endpoint.address,
				Username:    "fixture",
				Password:    password,
				TLSConfig:   &vmess.TLSConfig{Host: "localhost"},
				QUIC:        endpoint.quic,
			})
			if err != nil {
				return err
			}
			err = ping(ctx, client, password == "local-test-password")
			_ = client.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func ping(ctx context.Context, client *trusttunnel.Client, authenticated bool) error {
	connection, err := client.ListenICMP(ctx)
	if !authenticated {
		if err == nil {
			defer connection.Close()
			_, _, _, _, _, err = connection.ReadPing()
		}
		if err == nil || !strings.Contains(err.Error(), "407") {
			return fmt.Errorf("expected authentication rejection, got %v", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer connection.Close()
	return exchangePings(connection)
}

func exchangePings(connection *trusttunnel.IcmpConn) error {
	addresses := []string{"127.0.0.1", "::1", "2001:db8::1", "::ffff:127.0.0.1"}
	for index, address := range addresses {
		err := connection.WritePing(0x1234, netip.MustParseAddr(address), 0xab00+uint16(index), 64, 256)
		if err != nil {
			return err
		}
	}
	for index, address := range addresses {
		id, source, icmpType, code, sequence, err := connection.ReadPing()
		if err != nil {
			return err
		}
		expected := netip.MustParseAddr(address)
		var expectedType uint8
		if expected.Is6() {
			expectedType = 129
		}
		if id != 0x1234 || source != expected || icmpType != expectedType || code != 0 || sequence != 0xab00+uint16(index) {
			return fmt.Errorf("unexpected reply: %d %s %d %d %d", id, source, icmpType, code, sequence)
		}
	}
	return nil
}
