package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/metacubex/kcp-go"
	"github.com/metacubex/mihomo/transport/kcptun"
)

const conversation = 0xf172a93c

type fecCase struct {
	DataShards   int      `json:"data_shards"`
	ParityShards int      `json:"parity_shards"`
	UDPMTU       int      `json:"udp_mtu"`
	Payload      string   `json:"payload"`
	Packets      []string `json:"packets"`
}

func localSocket() net.PacketConn {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	return socket
}

func tune(stream *kcp.UDPSession, mtu int) {
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	stream.SetStreamMode(true)
	stream.SetWriteDelay(false)
	stream.SetNoDelay(0, 30, 2, 1)
	stream.SetWindowSize(32, 32)
	stream.SetACKNoDelay(true)
	if !stream.SetMtu(mtu) {
		panic("Go KCP rejected fixture MTU")
	}
}

func capture(config kcptun.Config, mtu, groups int) fecCase {
	config.FillDefaults()
	receiver := localSocket()
	defer receiver.Close()
	receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	sender := localSocket()
	defer sender.Close()
	stream, err := kcp.NewConn4(conversation, receiver.LocalAddr(), nil, config.DataShard, config.ParityShard, false, sender)
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	tune(stream, mtu)
	maximum := mtu - 8 - kcp.IKCP_OVERHEAD
	length := (config.DataShard*groups-1)*maximum + 17
	payload := make([]byte, length)
	for index := range payload {
		payload[index] = byte(index*73 + index/16)
	}
	if size, err := stream.Write(payload); err != nil || size != len(payload) {
		panic("Go KCP failed to write FEC fixture payload")
	}
	result := fecCase{
		DataShards: config.DataShard, ParityShards: config.ParityShard, UDPMTU: mtu, Payload: hex.EncodeToString(payload),
	}
	buffer := make([]byte, 1500)
	for index := 0; index < (config.DataShard+config.ParityShard)*groups; index++ {
		size, _, err := receiver.ReadFrom(buffer)
		if err != nil {
			panic(err)
		}
		result.Packets = append(result.Packets, hex.EncodeToString(buffer[:size]))
	}
	return result
}

func record() {
	profiles := []fecCase{
		capture(kcptun.Config{DataShard: 3, ParityShard: 2}, 128, 2),
		capture(kcptun.Config{}, 128, 1),
		capture(kcptun.Config{DataShard: 3, ParityShard: 2}, 1500, 1),
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(profiles); err != nil {
		panic(err)
	}
}

func checkTiming() {
	receiver := localSocket()
	defer receiver.Close()
	sender := localSocket()
	defer sender.Close()
	stream, err := kcp.NewConn4(conversation, receiver.LocalAddr(), nil, 3, 2, false, sender)
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	tune(stream, 128)

	acknowledger := kcp.NewKCP(conversation, func(data []byte, length int) {
		if _, err := receiver.WriteTo(data[:length], sender.LocalAddr()); err != nil {
			panic(err)
		}
	})
	var payload [96]byte
	buffer := make([]byte, 1500)
	read := func(sequence uint32, flag uint16) []byte {
		receiver.SetReadDeadline(time.Now().Add(time.Second))
		size, _, err := receiver.ReadFrom(buffer)
		if err != nil {
			panic(err)
		}
		if size != 128 || binary.LittleEndian.Uint32(buffer[:4]) != sequence || binary.LittleEndian.Uint16(buffer[4:6]) != flag {
			panic(fmt.Sprintf("expected FEC sequence %d and flag %x, got %x", sequence, flag, buffer[:6]))
		}
		return buffer[:size]
	}
	for index, sequence := range []uint32{0, 1, 2, 5, 6, 7} {
		// A long final gap suppresses the first group's parity. A long earlier gap
		// leaves the second group's originals available for its parity.
		if index == 2 || index == 4 {
			time.Sleep(600 * time.Millisecond)
		}
		payload[0] = byte(index)
		if size, err := stream.Write(payload[:]); err != nil || size != len(payload) {
			panic("Go sender failed to write timing fixture data")
		}
		packet := read(sequence, 0xf1)
		if acknowledger.Input(packet[8:], kcp.IKCP_PACKET_REGULAR, true) != 0 || acknowledger.Recv(payload[:]) != len(payload) {
			panic("Go peer failed to acknowledge timing fixture data")
		}
	}
	read(8, 0xf2)
	read(9, 0xf2)
	fmt.Println("data 0 1 2 5 6 7; parity 8 9")
}

func echo(length int64) {
	socket := localSocket()
	defer socket.Close()
	listener, err := kcp.ServeConn(nil, 3, 2, socket)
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
	tune(stream, 128)
	if _, err := io.CopyN(stream, stream, length); err != nil {
		panic(err)
	}
	fmt.Printf("echoed %d\n", kcp.DefaultSnmp.Copy().FECRecovered)
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 1 {
		record()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "timing" {
		checkTiming()
		return
	}
	if len(os.Args) != 3 || os.Args[1] != "echo" {
		panic("expected echo and length")
	}
	length, err := strconv.ParseInt(os.Args[2], 10, 32)
	if err != nil {
		panic(err)
	}
	echo(length)
}
