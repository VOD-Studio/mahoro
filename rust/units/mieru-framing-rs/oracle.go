// Run with the pinned Mihomo go.mod. This probe only reads and writes memory.
package main

import (
	"bytes"
	"fmt"
	"net"

	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/metacubex/mihomo/transport/socks5"
)

type memoryConn struct {
	net.Conn
	wire bytes.Buffer
}

func (c *memoryConn) Read(p []byte) (int, error)  { return c.wire.Read(p) }
func (c *memoryConn) Write(p []byte) (int, error) { return c.wire.Write(p) }

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func emitSocks(name string, code uint8, address model.AddrSpec, write func(*bytes.Buffer) error) {
	var addr, wire bytes.Buffer
	check(address.WriteToSocks5(&addr))
	check(write(&wire))
	fmt.Printf("socks %s %02x %x %x\n", name, code, addr.Bytes(), wire.Bytes())
}

func main() {
	type namedAddress struct {
		name string
		addr model.AddrSpec
	}
	addresses := []namedAddress{
		{"ipv4", model.AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 8080}},
		{"ipv6", model.AddrSpec{IP: net.IPv6loopback, Port: 443}},
		{"domain", model.AddrSpec{FQDN: "echo.test", Port: 5353}},
	}
	for _, target := range addresses {
		for _, command := range []struct {
			name string
			code uint8
		}{
			{"connect", constant.Socks5ConnectCmd},
			{"associate", constant.Socks5UDPAssociateCmd},
		} {
			emitSocks(command.name+"-"+target.name, command.code, target.addr, func(w *bytes.Buffer) error {
				return model.WriteSocks5Request(w, command.code, target.addr)
			})
		}
	}
	binds := []namedAddress{addresses[0], addresses[1], {"mihomo-unspecified", model.AddrSpec{IP: net.IPv4zero}}}
	for _, bind := range binds {
		emitSocks("success-"+bind.name, constant.Socks5ReplySuccess, bind.addr, func(w *bytes.Buffer) error {
			return model.WriteSocks5Response(w, constant.Socks5ReplySuccess, bind.addr)
		})
	}

	var stream memoryConn
	tunnel := common.NewPacketOverStreamTunnel(&stream)
	payloads := [][]byte{[]byte("echo"), bytes.Repeat([]byte{0x00, 0xff, 0x42, 0x00}, 80), {}}
	var packets [][]byte
	for i, target := range addresses {
		var addr bytes.Buffer
		check(target.addr.WriteToSocks5(&addr))
		packet, err := socks5.EncodeUDPPacket(socks5.Addr(addr.Bytes()), payloads[i])
		check(err)
		packets = append(packets, packet)
		start := stream.wire.Len()
		if n, err := tunnel.Write(packet); err != nil || n != len(packet) {
			panic(fmt.Sprintf("write returned %d, %v", n, err))
		}
		fmt.Printf("packet %s %x %x\n", target.name, packet, stream.wire.Bytes()[start:])
	}
	for _, packet := range packets {
		out := make([]byte, len(packet))
		n, err := tunnel.Read(out)
		if err != nil || n != len(packet) || !bytes.Equal(out, packet) {
			panic(fmt.Sprintf("read returned %d, %v", n, err))
		}
	}
	if stream.wire.Len() != 0 {
		panic("bytes left after reading the packets")
	}
}
