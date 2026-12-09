// mKCP stream interoperability peer backed by the pinned Go implementation.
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

	"github.com/metacubex/mihomo/transport/mkcp"
)

const size = 128 * 1024

func main() {
	if len(os.Args) != 5 {
		log.Fatal("expected mode, address, seed and header")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	config := mkcp.Config{Seed: os.Args[3], Header: os.Args[4]}
	var conn net.Conn
	var err error
	outgoing, incoming := byte('S'), byte('C')
	switch os.Args[1] {
	case "server":
		socket, err := net.ListenPacket("udp", os.Args[2])
		check(err)
		listener, err := mkcp.Listen(ctx, socket, config)
		check(err)
		defer listener.Close()
		fmt.Println(listener.Addr())
		conn, err = listener.Accept()
		check(err)
	case "client":
		socket, err := net.Dial("udp", os.Args[2])
		check(err)
		conn, err = mkcp.Dial(ctx, socket, config)
		check(err)
		outgoing, incoming = incoming, outgoing
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	sent := make(chan error, 1)
	go func() {
		_, err := conn.Write(sequence(outgoing))
		sent <- err
	}()
	body := make([]byte, size)
	_, err = io.ReadFull(conn, body)
	check(err)
	if !bytes.Equal(body, sequence(incoming)) {
		log.Fatal("received different bytes")
	}
	check(<-sent)
	fmt.Println("passed")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func sequence(seed byte) []byte {
	body := make([]byte, size)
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
