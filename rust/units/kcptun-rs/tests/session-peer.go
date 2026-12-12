package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/metacubex/kcp-go"
)

func main() {
	length, err := strconv.ParseInt(os.Args[1], 10, 32)
	if err != nil {
		panic(err)
	}
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer packetConn.Close()
	listener, err := kcp.ServeConn(nil, 0, 0, packetConn)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Println(packetConn.LocalAddr())
	stream, err := listener.AcceptKCP()
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(8 * time.Second))
	stream.SetStreamMode(true)
	stream.SetWriteDelay(false)
	stream.SetNoDelay(0, 30, 2, 1)
	stream.SetWindowSize(4, 4)
	if !stream.SetMtu(128) {
		panic("Go KCP rejected fixture MTU")
	}
	stream.SetACKNoDelay(true)
	if _, err := io.CopyN(stream, stream, length); err != nil {
		panic(err)
	}
	fmt.Println("echoed")
	// The Rust fixture closes this pipe after receiving the complete echo.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}
