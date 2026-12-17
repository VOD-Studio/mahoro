package main

import (
	"bytes"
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

type packetCase struct {
	Mode    string   `json:"mode"`
	UDPMTU  int      `json:"udp_mtu"`
	Payload string   `json:"payload"`
	Packets []string `json:"packets"`
}

func packetConn() net.PacketConn {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	return socket
}

func blockFor(mode string) kcp.BlockCrypt {
	config := kcptun.Config{Crypt: mode, Key: "packet-fixture"}
	if mode == "aes" {
		config.Crypt = ""
	}
	config.FillDefaults()
	return config.NewBlock()
}

func tune(stream *kcp.UDPSession, mtu int) {
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	stream.SetStreamMode(true)
	stream.SetWriteDelay(false)
	stream.SetNoDelay(0, 30, 2, 1)
	stream.SetWindowSize(4, 4)
	stream.SetACKNoDelay(true)
	if !stream.SetMtu(mtu) {
		panic("Go KCP rejected the fixture MTU")
	}
}

func capture(mode string, mtu, length int) packetCase {
	receiver := packetConn()
	defer receiver.Close()
	receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	sender := packetConn()
	defer sender.Close()
	stream, err := kcp.NewConn4(conversation, receiver.LocalAddr(), blockFor(mode), 0, 0, false, sender)
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	tune(stream, mtu)
	payload := make([]byte, length)
	for i := range payload {
		payload[i] = byte(i*73 + i/16)
	}
	if size, err := stream.Write(payload); err != nil || size != len(payload) {
		panic("Go KCP failed to write fixture payload")
	}
	maximum := mtu - kcp.IKCP_OVERHEAD
	if mtu > 1500 {
		maximum = 1500 - kcp.IKCP_OVERHEAD
	}
	switch mode {
	case "null":
	case "aes-128-gcm":
		maximum -= 12 + 16
	default:
		maximum -= 20
	}
	count := (length + maximum - 1) / maximum
	result := packetCase{Mode: mode, UDPMTU: mtu, Payload: hex.EncodeToString(payload)}
	buffer := make([]byte, 1500)
	for i := 0; i < count; i++ {
		size, _, err := receiver.ReadFrom(buffer)
		if err != nil {
			panic(err)
		}
		result.Packets = append(result.Packets, hex.EncodeToString(buffer[:size]))
	}
	return result
}

func record() {
	var entropy [4096]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	// The capture fixes just the nonce source in the Go fixture process.
	kcp.SetEntropy(bytes.NewReader(entropy[:]))
	var cases []packetCase
	for _, mode := range []string{"null", "none", "aes", "aes-128", "aes-192", "aes-128-gcm", "salsa20", "twofish", "3des", "cast5", "blowfish", "xtea", "tea", "xor"} {
		cases = append(cases, capture(mode, 128, 6), capture(mode, 128, 211), capture(mode, 1600, 1510))
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(cases); err != nil {
		panic(err)
	}
}

func echo(mode string, length int64, fec string) {
	socket := packetConn()
	defer socket.Close()
	var dataShards, parityShards int
	switch fec {
	case "":
	case "fec":
		dataShards, parityShards = 3, 2
	case "default-fec":
		config := kcptun.Config{}
		config.FillDefaults()
		dataShards, parityShards = config.DataShard, config.ParityShard
	default:
		panic("unknown FEC fixture configuration")
	}
	listener, err := kcp.ServeConn(blockFor(mode), dataShards, parityShards, socket)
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
	if fec == "default-fec" {
		stream.SetWindowSize(128, 512)
	}
	if _, err := io.CopyN(stream, stream, length); err != nil {
		panic(err)
	}
	if fec != "" {
		fmt.Printf("echoed %d\n", kcp.DefaultSnmp.Copy().FECRecovered)
	} else {
		fmt.Println("echoed")
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 1 {
		record()
		return
	}
	if (len(os.Args) != 4 && len(os.Args) != 5) || os.Args[1] != "echo" {
		panic("expected echo mode, length, and optional FEC")
	}
	length, err := strconv.ParseInt(os.Args[3], 10, 32)
	if err != nil {
		panic(err)
	}
	var fec string
	if len(os.Args) == 5 {
		fec = os.Args[4]
	}
	echo(os.Args[2], length, fec)
}
