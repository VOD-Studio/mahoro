// Measure the pinned Linux ListenPacket policy in a private network namespace.
// Bring up lo and assign 10.241.73.2/32 and fd43:241:73::2/128 to it first.
package main

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
)

func main() {
	mark := uint32(0x80006353)
	for _, test := range []struct {
		network, echo, local string
		expected             uint32
	}{
		{"udp4", "127.0.0.1:0", "", mark},
		{"udp4", "127.0.0.1:0", "0.0.0.0:0", 0},
		{"udp4", "127.0.0.1:0", "127.0.0.1:0", 0},
		{"udp4", "127.0.0.1:0", "10.241.73.2:0", mark},
		{"udp6", "[::1]:0", "", mark},
		{"udp6", "[::1]:0", "[::]:0", 0},
		{"udp6", "[::1]:0", "[::1]:0", 0},
		{"udp6", "[::1]:0", "[fd43:241:73::2]:0", mark},
	} {
		actual, err := echoMark(test.network, test.echo, test.local, int(int32(mark)))
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%s\t%08x\n", test.echo, test.local, actual)
		if actual != test.expected {
			panic(fmt.Sprintf("mark %08x, expected %08x", actual, test.expected))
		}
	}
}

func echoMark(network, address, local string, mark int) (uint32, error) {
	echo, err := net.ListenPacket(network, address)
	if err != nil {
		return 0, err
	}
	defer echo.Close()
	peer := echo.LocalAddr().(*net.UDPAddr)
	options := dialer.NewDialer(dialer.WithRoutingMark(mark))
	socket, err := options.ListenPacket(context.Background(), network, local, peer.AddrPort())
	if err != nil {
		return 0, err
	}
	defer socket.Close()
	raw, err := socket.(*net.UDPConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var actual int
	var markError error
	if err := raw.Control(func(fd uintptr) {
		actual, markError = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
	}); err != nil {
		return 0, err
	}
	if markError != nil {
		return 0, markError
	}
	deadline := time.Now().Add(2 * time.Second)
	if err := echo.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	if err := socket.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	if _, err := socket.WriteTo([]byte("ping"), peer); err != nil {
		return 0, err
	}
	var buffer [16]byte
	n, sender, err := echo.ReadFrom(buffer[:])
	if err != nil {
		return 0, err
	}
	if _, err := echo.WriteTo(buffer[:n], sender); err != nil {
		return 0, err
	}
	n, sender, err = socket.ReadFrom(buffer[:])
	if err != nil {
		return 0, err
	}
	if string(buffer[:n]) != "ping" || sender.String() != peer.String() {
		return 0, fmt.Errorf("unexpected echo %q from %s", buffer[:n], sender)
	}
	return uint32(actual), nil
}
