package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/kcp-go"
)

func main() {
	if os.Args[1] == "receive-edge" {
		checkReceiveEdge()
		return
	}
	if os.Args[1] == "receive-window" {
		checkLargeReceiveWindow()
		return
	}
	if os.Args[1] == "send-window" {
		checkLargeSendWindow()
		return
	}
	if os.Args[1] == "dead" {
		checkDeadLink()
		return
	}
	if os.Args[1] == "congestion" || os.Args[1] == "congestion-fast" {
		checkCongestion(os.Args[1] == "congestion-fast")
		return
	}
	windowProbe := os.Args[1] == "window"
	ackClocking := os.Args[1] == "ack"
	lengthArgument, controlCongestion := strings.CutPrefix(os.Args[1], "cw:")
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
	noCongestion := 1
	if controlCongestion {
		noCongestion = 0
	}
	stream.SetNoDelay(0, 30, 2, noCongestion)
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
	length, err := strconv.ParseInt(lengthArgument, 10, 32)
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

func checkLargeSendWindow() {
	const conv = 0xf382a163
	var dataPackets int
	var credit []byte
	sender := kcp.NewKCP(conv, func(data []byte, size int) {
		if data[4] == kcp.IKCP_CMD_PUSH {
			dataPackets++
		}
	})
	peer := kcp.NewKCP(conv, func(data []byte, size int) {
		credit = bytes.Clone(data[:size])
	})
	sender.WndSize(65536, 32)
	peer.WndSize(4, 3)
	sender.NoDelay(0, 10, 2, 1)
	peer.NoDelay(0, 10, 2, 1)
	if sender.SetMtu(64) != 0 || peer.SetMtu(64) != 0 || peer.Send([]byte("credit")) != 0 {
		panic("could not initialize the KCP send-window fixture")
	}
	for deadline := time.Now().Add(time.Second); len(credit) == 0 && time.Now().Before(deadline); {
		peer.Update()
		if len(credit) == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if sender.Input(credit, kcp.IKCP_PACKET_REGULAR, false) != 0 {
		panic("KCP did not accept the peer's advertised window")
	}
	for range 5 {
		if sender.Send(make([]byte, 40)) != 0 {
			panic("could not queue fixture data")
		}
	}
	for deadline := time.Now().Add(time.Second); dataPackets == 0 && time.Now().Before(deadline); {
		sender.Update()
		if dataPackets == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	fmt.Println(dataPackets)
}

type receiveWindowEndpoint struct {
	session *kcp.KCP
	packet  [][]byte
}

func newReceiveWindowEndpoint(window int) *receiveWindowEndpoint {
	e := &receiveWindowEndpoint{}
	e.session = kcp.NewKCP(0xf382a163, func(b []byte, n int) {
		e.packet = append(e.packet, bytes.Clone(b[:n]))
	})
	e.session.WndSize(32, window)
	e.session.NoDelay(0, 10, 2, 1)
	if e.session.SetMtu(64) != 0 {
		panic("fixture MTU rejected")
	}
	return e
}

func (e *receiveWindowEndpoint) write(payload []byte) {
	if e.session.Send(payload) != 0 {
		panic("fixture write rejected")
	}
}

func (e *receiveWindowEndpoint) input(packet []byte) {
	if e.session.Input(packet, kcp.IKCP_PACKET_REGULAR, true) != 0 {
		panic("pinned receiver rejected ordinary peer output")
	}
}

func (e *receiveWindowEndpoint) next(count int) [][]byte {
	deadline := time.Now().Add(time.Second)
	for len(e.packet) < count && time.Now().Before(deadline) {
		e.session.Update()
		if len(e.packet) < count {
			time.Sleep(time.Millisecond)
		}
	}
	if len(e.packet) != count {
		panic("pinned witness produced an unexpected packet count")
	}
	out := e.packet
	e.packet = nil
	return out
}

func (e *receiveWindowEndpoint) receive(expected []byte) {
	payload := make([]byte, len(expected))
	if n := e.session.Recv(payload); n != len(payload) || !bytes.Equal(payload, expected) {
		panic("pinned delivered incorrect in-order payload")
	}
}

func observeReceiveWindow(packet []byte) string {
	credit := binary.LittleEndian.Uint16(packet[6:8])
	una := binary.LittleEndian.Uint32(packet[16:20])
	return fmt.Sprintf("%d/%d", credit, una)
}

func checkLargeReceiveWindow() {
	for _, window := range []int{65535, 65536, 65537, 65538, 131072, 1048583, 2147483647, 2147483648} {
		peer, receiver := newReceiveWindowEndpoint(32), newReceiveWindowEndpoint(window)
		first := bytes.Repeat([]byte{31}, 40)
		second := bytes.Repeat([]byte{73}, 40)
		peer.write(first)
		peer.write(second)
		output := peer.next(2)
		receiver.write([]byte("before"))
		before := observeReceiveWindow(receiver.next(1)[0])

		receiver.input(output[1])
		outOfOrder := observeReceiveWindow(receiver.next(1)[0])
		if receiver.session.PeekSize() != -1 {
			panic("pinned delivered data across the deliberate gap")
		}
		receiver.input(output[0])
		afterGap := observeReceiveWindow(receiver.next(1)[0])
		receiver.receive(first)
		receiver.write([]byte("after first complete read"))
		afterOne := observeReceiveWindow(receiver.next(1)[0])
		receiver.receive(second)
		receiver.write([]byte("drained"))
		drained := observeReceiveWindow(receiver.next(1)[0])
		fmt.Printf("%d %s %s %s %s %s\n", window, before, outOfOrder, afterGap, afterOne, drained)
	}
}

// Test the sequence comparison at each side of the half-space boundary.
// Probe one position per fresh receiver so no earlier ACK can advance UNA.
func checkReceiveEdge() {
	peer := newReceiveWindowEndpoint(32)
	peer.write([]byte{42})
	packet := peer.next(1)[0]
	for _, window := range []int64{65538, 1048583, 2147483647, 2147483648, 2147483649, 4294967295, 4294967296, 4295032834, 9223372036854775807} {
		for _, sn := range []uint32{0, 1, 65537, uint32(window - 1), uint32(window), 0x7fffffff, 0x80000000, 0xffffffff} {
			binary.LittleEndian.PutUint32(packet[12:], sn)
			receiver := newReceiveWindowEndpoint(int(window))
			receiver.input(packet)
			ack := "-"
			if len(receiver.packet) != 0 {
				ack = observeReceiveWindow(receiver.next(1)[0])
			}
			fmt.Printf("%d %d %s %d\n", window, sn, ack, receiver.session.PeekSize())
		}
	}
}

func checkCongestion(fast bool) {
	const conv = 0xf382a163
	var dataPackets [][]byte
	var lastAck []byte
	sender := kcp.NewKCP(conv, func(data []byte, size int) {
		dataPackets = append(dataPackets, bytes.Clone(data[:size]))
	})
	receiver := kcp.NewKCP(conv, func(data []byte, size int) {
		lastAck = bytes.Clone(data[:size])
	})
	resend := 2
	if fast {
		resend = 1
	}
	sender.NoDelay(0, 10, resend, 0)
	receiver.NoDelay(0, 10, 2, 1)
	sender.WndSize(12, 12)
	receiver.WndSize(12, 12)
	if sender.SetMtu(64) != 0 || receiver.SetMtu(64) != 0 {
		panic("Go congestion fixture MTU rejected")
	}
	var payload [40]byte
	for index := 0; index < 16; index++ {
		payload[0] = byte(index)
		if sender.Send(payload[:]) != 0 {
			panic("Go congestion fixture write failed")
		}
	}
	nextBatch := func(expected int) [][]byte {
		deadline := time.Now().Add(2 * time.Second)
		for len(dataPackets) < expected && time.Now().Before(deadline) {
			sender.Update()
			if len(dataPackets) < expected {
				time.Sleep(time.Millisecond)
			}
		}
		if len(dataPackets) != expected {
			panic(fmt.Sprintf("Go congestion fixture emitted %d frames, expected %d", len(dataPackets), expected))
		}
		batch := dataPackets
		dataPackets = nil
		return batch
	}
	deliver := func(batch [][]byte) {
		lastAck = nil
		for _, packet := range batch {
			if receiver.Input(packet, kcp.IKCP_PACKET_REGULAR, true) != 0 || receiver.Recv(payload[:]) != len(payload) {
				panic("Go congestion fixture receive failed")
			}
		}
		if lastAck == nil || sender.Input(lastAck, kcp.IKCP_PACKET_REGULAR, true) != 0 {
			panic("Go congestion fixture failed to return cumulative ACK")
		}
	}
	window := func() uint64 { return reflect.ValueOf(sender).Elem().FieldByName("cwnd").Uint() }
	sender.Update()
	if len(dataPackets) != 0 || window() != 1 {
		panic("Go congestion initial flush did not establish a one-segment window")
	}
	for _, count := range []int{1, 2, 2, 2} {
		deliver(nextBatch(count))
	}
	flight := nextBatch(4)
	if window() != 4 {
		panic("Go congestion avoidance did not reach a four-segment window")
	}
	if fast {
		lastAck = nil
		if receiver.Input(flight[1], kcp.IKCP_PACKET_REGULAR, true) != 0 || receiver.PeekSize() != -1 || lastAck == nil {
			panic("Go congestion fixture did not acknowledge the reordered segment")
		}
		if sender.Input(lastAck, kcp.IKCP_PACKET_REGULAR, true) != 0 {
			panic("Go sender rejected the selective ACK")
		}
		retry := nextBatch(1)
		if window() != 3 {
			panic("Go fast recovery did not reduce the window to three segments")
		}
		if receiver.Input(retry[0], kcp.IKCP_PACKET_REGULAR, true) != 0 {
			panic("Go receiver rejected the retransmission")
		}
		for index := 0; index < 2; index++ {
			if receiver.Recv(payload[:]) != len(payload) {
				panic("Go receiver failed to recover two ordered segments")
			}
		}
		if sender.Input(lastAck, kcp.IKCP_PACKET_REGULAR, true) != 0 {
			panic("Go sender rejected the cumulative ACK")
		}
		nextBatch(1)
		fmt.Println("bursts 1 2 2 2 4; fast recovery reduces to 3; next burst 1")
		return
	}
	retransmissions := nextBatch(4)
	if window() != 1 {
		panic("Go timeout did not restore the one-segment window")
	}
	deliver(retransmissions)
	nextBatch(2)
	fmt.Println("bursts 1 2 2 2 4; timeout resets to 1; next burst 2")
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
