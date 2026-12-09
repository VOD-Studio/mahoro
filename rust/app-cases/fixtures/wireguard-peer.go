// WireGuard interoperability peer using the pinned Mihomo dependencies.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"

	stack "github.com/metacubex/sing-wireguard"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
)

type loopbackBind struct {
	sync.RWMutex
	socket *net.UDPConn
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.Lock()
	defer b.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(
		netip.MustParseAddr("127.0.0.1"), port,
	)))
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	read := func(packets [][]byte, sizes []int, peers []conn.Endpoint) (int, error) {
		size, peer, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0], peers[0] = size, &conn.StdNetEndpoint{AddrPort: peer}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *loopbackBind) Close() error {
	b.Lock()
	defer b.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *loopbackBind) Send(packets [][]byte, peer conn.Endpoint) error {
	b.RLock()
	socket := b.socket
	b.RUnlock()
	if socket == nil {
		return net.ErrClosed
	}
	addr := peer.(*conn.StdNetEndpoint).AddrPort
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, addr); err != nil {
			return err
		}
	}
	return nil
}

func (*loopbackBind) BatchSize() int       { return 1 }
func (*loopbackBind) SetMark(uint32) error { return nil }
func (*loopbackBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(text)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: addr}, nil
}

type echoPorts struct {
	IP  string `json:"ip"`
	TCP uint16 `json:"tcp"`
	UDP uint16 `json:"udp"`
}

func echo(stack *stack.StackDevice, addr netip.Addr) echoPorts {
	ctx := context.Background()
	family := "4"
	if addr.Is6() {
		family = "6"
	}
	tcp, err := stack.ListenTCP(ctx, "tcp"+family, netip.AddrPortFrom(addr, 0))
	check(err)
	go func() {
		for {
			stream, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	udp, err := stack.ListenUDP(ctx, "udp"+family, netip.AddrPortFrom(addr, 0))
	check(err)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(buffer[:n], peer)
		}
	}()
	return echoPorts{addr.String(), uint16(tcp.Addr().(*net.TCPAddr).Port), uint16(udp.LocalAddr().(*net.UDPAddr).Port)}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	if len(os.Args) < 3 || len(os.Args) > 4 {
		log.Fatal("expected local IPv4 and IPv6 addresses and an optional client public key")
	}
	v4, v6 := netip.MustParseAddr(os.Args[1]), netip.MustParseAddr(os.Args[2])
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	clientPublic := clientKey.PublicKey().Bytes()
	if len(os.Args) == 4 {
		clientPublic, err = base64.StdEncoding.DecodeString(os.Args[3])
		check(err)
	}
	var psk [32]byte
	_, err = rand.Read(psk[:])
	check(err)
	stack, err := stack.NewStackDevice([]netip.Prefix{
		netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128),
	}, 1408)
	check(err)
	bind := &loopbackBind{}
	peer := device.NewDevice(stack, bind, device.NewLogger(device.LogLevelSilent, ""), 1)
	defer peer.Close()
	config := fmt.Sprintf("private_key=%x\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.173.0.2/32\nallowed_ip=fd73::2/128\n",
		serverKey.Bytes(), clientPublic, psk)
	check(peer.IpcSet(config))
	check(peer.Up())
	bind.RLock()
	port := bind.socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	bind.RUnlock()
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"port": port, "public": base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		"client-public": base64.StdEncoding.EncodeToString(clientPublic),
		"private":       base64.StdEncoding.EncodeToString(clientKey.Bytes()), "psk": base64.StdEncoding.EncodeToString(psk[:]),
		"echo": []echoPorts{echo(stack, v4), echo(stack, v6)},
	}))
	_, _ = io.Copy(io.Discard, os.Stdin)
}
