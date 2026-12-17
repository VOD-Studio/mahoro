package main

import (
	"bufio"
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

func config(compressed bool) kcptun.Config {
	return kcptun.Config{Crypt: "null", MTU: 128, NoComp: !compressed, AckNodelay: true}
}

func localSocket() (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func server(configuration kcptun.Config, streamTimeout time.Duration, pauseFirst bool) {
	socket, err := localSocket()
	if err != nil {
		panic(err)
	}
	fmt.Println(socket.LocalAddr())
	done := make(chan error, 1)
	resume := make(chan struct{})
	go func() {
		done <- kcptun.NewServer(configuration).Serve(socket, func(conn net.Conn) {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(streamTimeout))
			id := conn.(*smux.Stream).ID()
			fmt.Printf("opened %d\n", id)
			if pauseFirst && id == 3 {
				var initial [1]byte
				if _, err := io.ReadFull(conn, initial[:]); err != nil {
					panic(err)
				}
				if _, err := conn.Write(initial[:]); err != nil {
					panic(err)
				}
				fmt.Printf("paused %d\n", id)
				<-resume
			}
			if _, err := io.Copy(conn, conn); err != nil && !errors.Is(err, io.EOF) {
				panic(err)
			}
			fmt.Printf("closed %d\n", id)
		})
	}()
	commands := bufio.NewReader(os.Stdin)
	if pauseFirst {
		if command, err := commands.ReadString('\n'); err != nil || command != "resume\n" {
			panic("expected Rust to release the first stream")
		}
		close(resume)
	}
	if _, err := io.Copy(io.Discard, commands); err != nil {
		panic(err)
	}
	socket.Close()
	<-done
}

func exchange(stream *smux.Stream, length int, marker byte) error {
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

func client(target string, compressed, oversized bool) {
	address, err := net.ResolveUDPAddr("udp4", target)
	if err != nil || !address.IP.IsLoopback() {
		panic("the fixture requires a loopback UDP address")
	}
	client := kcptun.NewClient(config(compressed))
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
	if oversized {
		defer first.Close()
		if err := exchange(first, 20000, 173); err != nil {
			panic(err)
		}
		fmt.Printf("echoed %d\n", first.ID())
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			panic(err)
		}
		return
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
	if err := first.Close(); err != nil {
		panic(err)
	}
	fmt.Printf("closed %d\n", first.ID())
	commands := bufio.NewReader(os.Stdin)
	if command, err := commands.ReadString('\n'); err != nil || command != "continue\n" {
		panic("expected Rust to confirm the first stream closed")
	}
	if err := exchange(second, 117, 209); err != nil {
		panic(err)
	}
	if err := second.Close(); err != nil {
		panic(err)
	}
	fmt.Printf("echoed %d %d\n", first.ID(), second.ID())
	if _, err := io.Copy(io.Discard, commands); err != nil {
		panic(err)
	}
}

func listenerClient(target string, marker byte) {
	address, err := net.ResolveUDPAddr("udp4", target)
	if err != nil || !address.IP.IsLoopback() {
		panic("the fixture requires a loopback UDP address")
	}
	client := kcptun.NewClient(kcptun.Config{Key: "async-kcptun-fixture"})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx, func(context.Context) (net.PacketConn, net.Addr, error) {
		socket, err := localSocket()
		return socket, address, err
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("opening %s\n", stream.LocalAddr())
	if err := exchange(stream, 497, marker); err != nil {
		panic(err)
	}
	fmt.Printf("ready %s\n", stream.LocalAddr())
	commands := bufio.NewReader(os.Stdin)
	if command, err := commands.ReadString('\n'); err != nil || command != "continue\n" {
		panic("expected Rust to release the large echo")
	}
	if err := exchange(stream, 196627, marker+73); err != nil {
		panic(err)
	}
	if err := stream.Close(); err != nil {
		panic(err)
	}
	fmt.Printf("closed %d\n", stream.ID())
	if _, err := io.Copy(io.Discard, commands); err != nil {
		panic(err)
	}
}

func receiveBuffer() {
	left, right := net.Pipe()
	config := smux.DefaultConfig()
	config.KeepAliveDisabled = true
	config.MaxReceiveBuffer = 10
	config.MaxStreamBuffer = 2
	server, err := smux.Server(left, config)
	if err != nil {
		panic(err)
	}
	defer server.Close()
	sender := smux.DefaultConfig()
	sender.KeepAliveDisabled = true
	client, err := smux.Client(right, sender)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	open := func() (*smux.Stream, *smux.Stream) {
		sent, err := client.OpenStream()
		if err != nil {
			panic(err)
		}
		accepted, err := server.AcceptStream()
		if err != nil {
			panic(err)
		}
		return sent, accepted
	}
	first, firstRead := open()
	second, secondRead := open()
	if n, err := first.Write([]byte("abcdefghijkl")); n != 12 || err != nil {
		panic(fmt.Sprintf("first frame write %d: %v", n, err))
	}
	secondWritten := make(chan error, 1)
	go func() {
		_, err := second.Write([]byte("S"))
		secondWritten <- err
	}()
	requireBlocked := func() {
		secondRead.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		n, err := secondRead.Read(make([]byte, 1))
		if n != 0 || !errors.Is(err, smux.ErrTimeout) {
			panic(fmt.Sprintf("second read before credit was positive: %d %v", n, err))
		}
		secondRead.SetReadDeadline(time.Time{})
	}
	read := func(stream *smux.Stream, expected string) {
		buffer := make([]byte, len(expected))
		if _, err := io.ReadFull(stream, buffer); err != nil || string(buffer) != expected {
			panic(fmt.Sprintf("expected %q, got %q: %v", expected, buffer, err))
		}
	}
	requireBlocked()
	read(firstRead, "ab")
	requireBlocked()
	read(firstRead, "c")
	read(secondRead, "S")
	read(firstRead, "defghijkl")
	if err := <-secondWritten; err != nil {
		panic(err)
	}
	fmt.Println("resumed at positive receive credit")
}

func main() {
	compressed := os.Args[2] == "snappy"
	switch os.Args[1] {
	case "server":
		server(config(compressed), 8*time.Second, false)
	case "keepalive-server":
		server(config(compressed), 24*time.Second, false)
	case "connected-aes-server":
		server(kcptun.Config{Key: "async-kcptun-fixture", NoComp: !compressed}, 8*time.Second, false)
	case "connected-aes-no-fec-server":
		server(kcptun.Config{
			Key: "async-kcptun-fixture", NoComp: !compressed, DataShard: -1, ParityShard: -1,
		}, 8*time.Second, false)
	case "v2-window-server":
		server(kcptun.Config{Key: "async-kcptun-fixture", SmuxVer: 2, StreamBuf: 8192}, 8*time.Second, true)
	case "client":
		client(os.Args[3], compressed, false)
	case "large-client":
		client(os.Args[3], compressed, true)
	case "listener-client":
		listenerClient(os.Args[3], os.Args[4][0])
	case "receive-buffer":
		receiveBuffer()
	default:
		panic("expected server or client")
	}
}
