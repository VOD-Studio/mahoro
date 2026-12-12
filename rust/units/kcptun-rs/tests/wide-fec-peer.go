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
	"time"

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
	block   openBlock
	limit   uint32
	mu      sync.Mutex
	packets []packet
}

func (c *recordingConn) WriteTo(wire []byte, address net.Addr) (int, error) {
	nonceSize := c.block.NonceSize()
	body, err := c.block.Open(nil, wire[:nonceSize], wire[nonceSize:], nil)
	if err != nil {
		return 0, err
	}
	seq := binary.LittleEndian.Uint32(body)
	if seq < c.limit {
		kind := binary.LittleEndian.Uint16(body[4:])
		c.mu.Lock()
		c.packets = append(c.packets, packet{seq, kind, hex.EncodeToString(body[6:])})
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(wire, address)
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

	data := make([]byte, 2*dataShards*(mtu-60)+302)
	for i := range data {
		data[i] = byte((i*53 + i/173 + 34) % 251)
	}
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

func main() {
	out := json.NewEncoder(os.Stdout)
	check(out.Encode([]exercise{run(254, 3, 162), run(254, 3, 163), run(252, 5, 98)}))
}
