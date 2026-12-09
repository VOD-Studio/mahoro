// Mekya transport peer backed by the pinned Go implementation.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/mekya"
	"github.com/metacubex/mihomo/transport/mkcp"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	config := mekya.Config{
		KCP:                            mkcp.Config{TTI: 15, Seed: "mekya-fixture", Header: "dtls"},
		MaxWriteSize:                   4096,
		MaxWriteDurationMs:             120,
		MaxSimultaneousWriteConnection: 4,
		PacketWritingBuffer:            256,
	}
	listener, err := mekya.Listen(ctx, socket, config)
	check(err)
	defer listener.Close()
	fmt.Println(listener.Addr())
	conn, err := listener.Accept()
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	sent := make(chan error, 1)
	go func() {
		_, err := conn.Write(sequence('S'))
		sent <- err
	}()
	got := make([]byte, 128*1024)
	_, err = io.ReadFull(conn, got)
	check(err)
	if !bytes.Equal(got, sequence('C')) {
		log.Fatal("received different bytes")
	}
	check(<-sent)
	fmt.Println("passed")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func sequence(seed byte) []byte {
	body := make([]byte, 128*1024)
	for i := range body {
		body[i] = seed + byte(i^(i>>8)^(i>>16))
	}
	return body
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
