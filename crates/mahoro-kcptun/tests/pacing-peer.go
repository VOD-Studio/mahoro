package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/metacubex/kcp-go"
	"github.com/metacubex/mihomo/transport/kcptun"
)

func main() {
	bytes, err := strconv.ParseInt(os.Args[1], 10, 32)
	if err != nil {
		panic(err)
	}
	rate, err := strconv.ParseUint(os.Args[2], 10, 32)
	if err != nil {
		panic(err)
	}
	config := kcptun.Config{Key: "local-kcp-rate-fixture"}
	config.FillDefaults()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer socket.Close()
	listener, err := kcp.ServeConn(config.NewBlock(), config.DataShard, config.ParityShard, socket)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Println(socket.LocalAddr())
	stream, err := listener.AcceptKCP()
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	stream.SetStreamMode(true)
	stream.SetWriteDelay(false)
	stream.SetNoDelay(0, 30, 2, 1)
	stream.SetWindowSize(32, 128)
	stream.SetACKNoDelay(true)
	stream.SetMtu(config.MTU)
	stream.SetRateLimit(uint32(rate))
	if _, err := io.CopyN(stream, stream, bytes); err != nil {
		panic(err)
	}
	fmt.Println("echoed")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}
