package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"
	"github.com/metacubex/kcp-go"
	"github.com/metacubex/mihomo/transport/kcptun"
)

type packet struct {
	Sequence uint32 `json:"sequence"`
	Kind     uint16 `json:"kind"`
	Body     string `json:"body"`
}

type exercise struct {
	MTU         int      `json:"mtu"`
	Data        int      `json:"data"`
	Parity      int      `json:"parity"`
	Delivered   int      `json:"delivered"`
	FECErrs     uint64   `json:"fec_errors"`
	Recovered   uint64   `json:"fec_recovered"`
	ParityIn    uint64   `json:"fec_parity_received"`
	Transmitted []packet `json:"packets"`
}

type openBlock interface {
	Open(dst, nonce, ciphertext, extra []byte) ([]byte, error)
	NonceSize() int
}

type recordingConn struct {
	net.PacketConn
	block          openBlock
	limit          uint32
	mu             sync.Mutex
	packets        []packet
	outgoingParity atomic.Uint64
	incomingParity atomic.Uint64
}

func (c *recordingConn) WriteTo(wire []byte, address net.Addr) (int, error) {
	nonceSize := c.block.NonceSize()
	body, err := c.block.Open(nil, wire[:nonceSize], wire[nonceSize:], nil)
	if err != nil {
		return 0, err
	}
	seq := binary.LittleEndian.Uint32(body)
	kind := binary.LittleEndian.Uint16(body[4:])
	if kind == 0xf2 {
		c.outgoingParity.Add(1)
	}
	if seq < c.limit {
		c.mu.Lock()
		c.packets = append(c.packets, packet{seq, kind, hex.EncodeToString(body[6:])})
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(wire, address)
}

func (c *recordingConn) ReadFrom(wire []byte) (int, net.Addr, error) {
	size, address, err := c.PacketConn.ReadFrom(wire)
	if err == nil && size >= c.block.NonceSize() {
		nonceSize := c.block.NonceSize()
		body, err := c.block.Open(nil, wire[:nonceSize], wire[nonceSize:size], nil)
		if err == nil && len(body) >= 6 && binary.LittleEndian.Uint16(body[4:]) == 0xf2 {
			c.incomingParity.Add(1)
		}
	}
	return size, address, err
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func tune(conn *kcp.UDPSession, mtu int) {
	conn.SetStreamMode(true)
	conn.SetWriteDelay(false)
	conn.SetNoDelay(1, 10, 2, 1)
	conn.SetACKNoDelay(true)
	conn.SetWindowSize(1024, 1024)
	if !conn.SetMtu(mtu) {
		panic("KCP rejected fixture MTU")
	}
	check(conn.SetDeadline(time.Now().Add(6 * time.Second)))
}

func payload(length int) []byte {
	data := make([]byte, length)
	for i := range data {
		data[i] = byte((i*53 + i/173 + 34) % 251)
	}
	return data
}

func run(dataShards, parityShards, mtu int) exercise {
	before := kcp.DefaultSnmp.Copy()
	config := kcptun.Config{Key: "ordinary wide FEC fixture", Crypt: "aes-128-gcm"}
	serverSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	check(err)
	defer serverSocket.Close()
	listener, err := kcp.ServeConn(config.NewBlock(), dataShards, parityShards, serverSocket)
	check(err)
	defer listener.Close()
	check(listener.SetDeadline(time.Now().Add(6 * time.Second)))

	block := config.NewBlock()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	check(err)
	defer socket.Close()
	tap := &recordingConn{
		PacketConn: socket,
		block:      block.(openBlock),
		limit:      uint32(2*(dataShards+parityShards) + 2),
	}
	client, err := kcp.NewConn4(0x862c0150, listener.Addr(), block, dataShards, parityShards, true, tap)
	check(err)
	defer client.Close()
	tune(client, mtu)

	data := payload(2*dataShards*(mtu-60) + 302)
	done := make(chan error, 1)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		conn, err := listener.AcceptKCP()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		tune(conn, mtu)
		received := make([]byte, len(data))
		if _, err := io.ReadFull(conn, received); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(received, data) {
			done <- fmt.Errorf("Go listener did not receive exact original bytes")
			return
		}
		_, err = conn.Write(received)
		done <- err
		<-finished
	}()

	_, err = client.Write(data)
	check(err)
	echo := make([]byte, len(data))
	_, err = io.ReadFull(client, echo)
	check(err)
	if !bytes.Equal(echo, data) {
		panic("Go client did not receive exact echoed bytes")
	}
	check(<-done)
	after := kcp.DefaultSnmp.Copy()
	tap.mu.Lock()
	packets := append([]packet(nil), tap.packets...)
	tap.mu.Unlock()
	return exercise{
		MTU: mtu, Data: dataShards, Parity: parityShards,
		Delivered: len(echo), FECErrs: after.FECErrs - before.FECErrs,
		Recovered:   after.FECRecovered - before.FECRecovered,
		ParityIn:    after.FECParityShards - before.FECParityShards,
		Transmitted: packets,
	}
}

func external(mode, address string) {
	const dataShards, parityShards, mtu = 254, 3, 162
	config := kcptun.Config{Key: "ordinary wide FEC fixture", Crypt: "aes-128-gcm"}
	block := config.NewBlock()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	check(err)
	defer socket.Close()
	tap := &recordingConn{
		PacketConn: socket,
		block:      block.(openBlock),
		limit:      2 * (dataShards + parityShards),
	}
	expected := payload(2*dataShards*(mtu-60) + 302)
	var stream *kcp.UDPSession
	switch mode {
	case "server":
		listener, err := kcp.ServeConn(block, dataShards, parityShards, tap)
		check(err)
		defer listener.Close()
		check(listener.SetDeadline(time.Now().Add(6 * time.Second)))
		fmt.Println(listener.Addr())
		stream, err = listener.AcceptKCP()
		check(err)
	case "client":
		target, err := net.ResolveUDPAddr("udp4", address)
		check(err)
		if !target.IP.IsLoopback() {
			panic("KCP fixture peer must be on loopback")
		}
		stream, err = kcp.NewConn4(0x862c0150, target, block, dataShards, parityShards, true, tap)
		check(err)
	default:
		panic("unknown wide FEC fixture mode")
	}
	defer stream.Close()
	tune(stream, mtu)
	if mode == "client" {
		_, err := stream.Write(expected)
		check(err)
	}
	received := make([]byte, len(expected))
	_, err = io.ReadFull(stream, received)
	check(err)
	if !bytes.Equal(received, expected) {
		panic("wide FEC fixture received different application bytes")
	}
	if mode == "server" {
		_, err := stream.Write(received)
		check(err)
		_, err = io.Copy(io.Discard, os.Stdin)
		check(err)
	}
	snmp := kcp.DefaultSnmp.Copy()
	fmt.Printf("%d %d %d %d %d\n",
		len(received), tap.outgoingParity.Load(), tap.incomingParity.Load(), snmp.FECRecovered, snmp.FECParityShards)
}

// Use the pinned codec directly at the largest group sizes. The loopback
// captures above separately verify the KCP and UDP headers on both sides.
func largeGroups() {
	for _, profile := range [][3]int{
		{2045, 3, 1408}, {4095, 1025, 128}, {3, 1024, 64},
		{65535, 1, 64}, {65532, 4, 64}, {32768, 32768, 64},
	} {
		data, parity, width := profile[0], profile[1], profile[2]
		encoder, err := reedsolomon.New(data, parity)
		check(err)
		shards := make([][]byte, data+parity)
		for i := range shards {
			shards[i] = make([]byte, width)
			if i < data {
				size := width - i*7%31
				binary.LittleEndian.PutUint16(shards[i], uint16(size))
				for j := 2; j < size; j++ {
					shards[i][j] = byte((i*53 + i/173 + j*11 + 34) % 251)
				}
			}
		}
		check(encoder.Encode(shards))
		for _, shard := range shards[data:] {
			_, err = os.Stdout.Write(shard)
			check(err)
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "large-groups" {
		largeGroups()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "server" {
		external("server", "")
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "client" {
		external("client", os.Args[2])
		return
	}
	out := json.NewEncoder(os.Stdout)
	check(out.Encode([]exercise{
		run(254, 3, 162), run(254, 3, 163), run(252, 5, 98),
		run(1022, 3, 98), run(1022, 3, 99), run(2045, 3, 98),
	}))
}
