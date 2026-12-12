package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/kcptun"
	"github.com/metacubex/smux"
)

func config() kcptun.Config {
	return kcptun.Config{Crypt: "null", MTU: 128, NoComp: true, AckNodelay: true}
}

func localSocket() (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func server() {
	socket, err := localSocket()
	if err != nil {
		panic(err)
	}
	fmt.Println(socket.LocalAddr())
	done := make(chan error, 1)
	go func() {
		done <- kcptun.NewServer(config()).Serve(socket, func(conn net.Conn) {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(8 * time.Second))
			fmt.Printf("opened %d\n", conn.(*smux.Stream).ID())
			if _, err := io.Copy(conn, conn); err != nil && !errors.Is(err, io.EOF) {
				panic(err)
			}
			fmt.Printf("closed %d\n", conn.(*smux.Stream).ID())
		})
	}()
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
	socket.Close()
	<-done
}

func exchange(stream *smux.Stream, length int, marker byte) error {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(8 * time.Second))
	payload := make([]byte, length)
	for index := range payload {
		payload[index] = marker + byte(index*73+index/16)
	}
	if count, err := stream.Write(payload); err != nil || count != len(payload) {
		return fmt.Errorf("write %d/%d: %v", count, len(payload), err)
	}
	response := make([]byte, length)
	if _, err := io.ReadFull(stream, response); err != nil || !bytes.Equal(response, payload) {
		return fmt.Errorf("echo mismatch for stream %d: %v", stream.ID(), err)
	}
	return nil
}

func client(target string) {
	address, err := net.ResolveUDPAddr("udp4", target)
	if err != nil || !address.IP.IsLoopback() {
		panic("the fixture requires a loopback UDP address")
	}
	client := kcptun.NewClient(config())
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	dial := func(context.Context) (net.PacketConn, net.Addr, error) {
		socket, err := localSocket()
		return socket, address, err
	}
	first, err := client.OpenStream(ctx, dial)
	if err != nil {
		panic(err)
	}
	second, err := client.OpenStream(ctx, dial)
	if err != nil {
		panic(err)
	}
	results := make(chan error, 2)
	go func() { results <- exchange(first, 497, 17) }()
	go func() { results <- exchange(second, 5719, 103) }()
	for index := 0; index < 2; index++ {
		if err := <-results; err != nil {
			panic(err)
		}
	}
	fmt.Printf("echoed %d %d\n", first.ID(), second.ID())
}

func main() {
	switch os.Args[1] {
	case "server":
		server()
	case "client":
		client(os.Args[2])
	default:
		panic("expected server or client")
	}
}
