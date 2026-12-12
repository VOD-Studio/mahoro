package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"time"

	"github.com/metacubex/kcp-go"
)

func main() {
	if os.Args[1] == "dead" {
		checkDeadLink()
		return
	}
	windowProbe := os.Args[1] == "window"
	ackClocking := os.Args[1] == "ack"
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
	window := 4
	if windowProbe {
		window = 1
	}
	stream.SetWindowSize(window, window)
	if !stream.SetMtu(128) {
		panic("Go KCP rejected fixture MTU")
	}
	stream.SetACKNoDelay(true)
	if windowProbe {
		checkWindowProbe(stream)
		return
	}
	if ackClocking {
		checkAckClocking(stream)
		return
	}
	length, err := strconv.ParseInt(os.Args[1], 10, 32)
	if err != nil {
		panic(err)
	}
	if _, err := io.CopyN(stream, stream, length); err != nil {
		panic(err)
	}
	fmt.Println("echoed")
	// The Rust fixture closes this pipe after receiving the complete echo.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}

func expectData(stream *kcp.UDPSession, text string) {
	data := make([]byte, len(text))
	if _, err := io.ReadFull(stream, data); err != nil || string(data) != text {
		panic(fmt.Sprintf("Go peer got %q, expected %q: %v", data, text, err))
	}
}

func checkWindowProbe(stream *kcp.UDPSession) {
	expectData(stream, "warm")
	fmt.Println("ready")
	commands := bufio.NewReader(os.Stdin)
	if line, err := commands.ReadString('\n'); err != nil || line != "drain\n" {
		panic("expected the window probe fixture to release the Go reader")
	}
	expectData(stream, "one")
	fmt.Println("drained")
	expectData(stream, "two")
	if _, err := stream.Write([]byte("onetwo")); err != nil {
		panic(err)
	}
	fmt.Println("echoed")
	if _, err := io.Copy(io.Discard, commands); err != nil {
		panic(err)
	}
}

func checkAckClocking(stream *kcp.UDPSession) {
	expectData(stream, "warm")
	fmt.Println("ready")
	commands := bufio.NewReader(os.Stdin)
	if line, err := commands.ReadString('\n'); err != nil || line != "send\n" {
		panic("expected the ACK fixture to release the Go writer")
	}
	if _, err := stream.Write([]byte("peer-first")); err != nil {
		panic(err)
	}
	expectData(stream, "queued")
	if _, err := stream.Write([]byte("queued")); err != nil {
		panic(err)
	}
	fmt.Println("echoed")
	if _, err := io.Copy(io.Discard, commands); err != nil {
		panic(err)
	}
}

func checkDeadLink() {
	const conv = 0xf382a163
	var sent, ack []byte
	sender := kcp.NewKCP(conv, func(data []byte, size int) { sent = bytes.Clone(data[:size]) })
	receiver := kcp.NewKCP(conv, func(data []byte, size int) { ack = bytes.Clone(data[:size]) })
	sender.NoDelay(1, 10, 2, 1)
	receiver.NoDelay(1, 10, 2, 1)
	readState := func() uint64 {
		// The pinned KCP API exposes no dead-link getter. Read its scalar flag after Update.
		return reflect.ValueOf(sender).Elem().FieldByName("state").Uint()
	}
	emit := func() []byte {
		sent = nil
		deadline := time.Now().Add(2 * time.Second)
		for sent == nil && time.Now().Before(deadline) {
			sender.Update()
			if sent == nil {
				time.Sleep(time.Millisecond)
			}
		}
		if sent == nil {
			panic("Go sender did not emit a KCP segment")
		}
		return sent
	}
	deliver := func(packet []byte, expected string) {
		ack = nil
		if receiver.Input(packet, kcp.IKCP_PACKET_REGULAR, true) != 0 || ack == nil {
			panic("Go receiver failed to acknowledge a normal KCP segment")
		}
		data := make([]byte, len(expected))
		if receiver.Recv(data) != len(data) || string(data) != expected {
			panic("Go receiver did not deliver the expected bytes")
		}
		if sender.Input(ack, kcp.IKCP_PACKET_REGULAR, true) != 0 || sender.WaitSnd() != 0 {
			panic("Go sender did not clear its acknowledged send queue")
		}
	}
	if sender.Send([]byte("warm")) != 0 {
		panic("Go warm-up write failed")
	}
	deliver(emit(), "warm")
	if sender.Send([]byte("held")) != 0 {
		panic("Go withheld write failed")
	}
	for transmission := 1; transmission <= 21; transmission++ {
		emit()
		var expected uint64
		if transmission >= 20 {
			expected = 0xffffffff
		}
		if state := readState(); state != expected {
			panic(fmt.Sprintf("Go dead-link state after %d sends is 0x%x", transmission, state))
		}
	}
	deliver(sent, "held")
	if sender.Send([]byte("next")) != 0 {
		panic("Go follow-up write failed")
	}
	deliver(emit(), "next")
	if readState() != 0xffffffff {
		panic("Go dead-link state cleared after subsequent progress")
	}
	fmt.Println("dead at 20 transmissions; ACK and follow-up data leave the flag latched")
}
