package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

const loopback = "127.0.0.1"

func port(argument string) uint16 {
	value, err := strconv.ParseUint(argument, 10, 16)
	if err != nil || value == 0 {
		panic("invalid fixture port")
	}
	return uint16(value)
}

func metadata(port uint16, network C.NetWork) *C.Metadata {
	return &C.Metadata{NetWork: network, DstIP: netip.MustParseAddr(loopback), DstPort: port}
}

func main() {
	if len(os.Args) != 7 {
		panic("expected version, UDP mode, proxy port, TCP port, and two UDP ports")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	peer, err := outbound.NewShadowQuic(outbound.ShadowQuicOption{
		Name: "Fixture", Server: loopback, Port: int(port(os.Args[3])),
		SNI: "localhost", Username: "loopback-user", Password: "loopback-password",
		QUICVersions: []string{os.Args[1]}, UDPOverStream: os.Args[2] == "stream",
		ALPN: []string{"h3"}, MaxDatagramFrameSize: 1350, MaxOpenStreams: 16,
	})
	if err != nil {
		panic(err)
	}
	defer peer.Close()
	first, delayed := port(os.Args[5]), port(os.Args[6])
	address := func(port uint16) *net.UDPAddr {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(loopback), port))
	}
	open := func(port uint16) net.PacketConn {
		conn, err := peer.ListenPacketContext(ctx, metadata(port, C.UDP))
		if err != nil {
			panic(err)
		}
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			panic(err)
		}
		return conn
	}
	exchange := func(conn net.PacketConn, destination uint16, payload string) uint16 {
		if _, err := conn.WriteTo([]byte(payload), address(destination)); err != nil {
			panic(err)
		}
		response := make([]byte, 128)
		n, from, err := conn.ReadFrom(response)
		if err != nil {
			panic(err)
		}
		if from.String() != address(destination).String() || n != 3+len(payload) ||
			response[0] != 'U' || string(response[3:n]) != payload {
			panic(fmt.Sprintf("invalid UDP echo: %q from %s", response[:n], from))
		}
		return binary.BigEndian.Uint16(response[1:3])
	}
	a, b := open(first), open(delayed)
	defer a.Close()
	defer b.Close()
	echoPort := exchange(a, first, "held")
	marker, err := peer.DialContext(ctx, metadata(port(os.Args[4]), C.TCP))
	if err != nil {
		panic(err)
	}
	defer marker.Close()
	if err := marker.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		panic(err)
	}
	if _, err := marker.Write([]byte("ready")); err != nil {
		panic(err)
	}
	echo := make([]byte, 6)
	if _, err := io.ReadFull(marker, echo); err != nil || string(echo) != "Tready" {
		panic(fmt.Sprintf("invalid readiness marker: %q (%v)", echo, err))
	}
	fmt.Println("ready")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil || line != "reload\n" {
		panic("missing reload signal")
	}
	if exchange(a, first, "continued") != echoPort {
		panic("held UDP target changed source port")
	}
	exchange(b, delayed, "first packet after reload")
	fmt.Println("echoed")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}
