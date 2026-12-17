// Record KCP or FEC headers for an ordinary AES-GCM Kcptun loopback transfer.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/transport/kcptun"
)

type packetOpener interface {
	NonceSize() int
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func main() {
	forward := flag.String("forward", "", "IPv4 loopback Kcptun listener")
	window := flag.Bool("window", false, "record KCP window headers without FEC")
	limit := flag.Int("limit", 1500, "maximum configured UDP payload")
	flag.Parse()
	server, err := netip.ParseAddrPort(*forward)
	if err != nil || !server.Addr().Is4() || !server.Addr().IsLoopback() {
		log.Fatal("expected an IPv4 loopback Kcptun listener")
	}
	config := kcptun.Config{Key: "local kcptun listener fixture key", Crypt: "aes-128-gcm"}
	block := config.NewBlock().(packetOpener)
	nonceSize := block.NonceSize()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()
	// Match the carrier's default receive buffer while observing small datagrams.
	if err := socket.SetReadBuffer(4 << 20); err != nil {
		log.Fatal(err)
	}
	if err := socket.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		log.Fatal(err)
	}
	fmt.Println(socket.LocalAddr())

	var client netip.AddrPort
	var buffer [1500]byte
	for {
		size, source, err := socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				return
			}
			log.Fatal(err)
		}
		direction, target := "server", client
		if source != server {
			if !source.Addr().IsLoopback() || client.IsValid() && source != client {
				log.Fatal("the relay accepts one loopback client")
			}
			client = source
			direction, target = "client", server
		}
		if size > *limit {
			log.Fatalf("datagram length %d exceeds MTU %d", size, *limit)
		}
		packet := buffer[:size]
		if size < nonceSize {
			log.Fatal("incomplete Kcptun envelope")
		}
		body, err := block.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
		if err != nil || len(body) < 6 {
			log.Fatal("invalid fixture Kcptun datagram")
		}
		if *window {
			printKCPWindow(direction, body)
		} else {
			sequence := binary.LittleEndian.Uint32(body[:4])
			kind := binary.LittleEndian.Uint16(body[4:6])
			if kind != 0xf1 && kind != 0xf2 {
				log.Fatal("expected a Kcptun FEC data or parity packet")
			}
			fmt.Printf("%s %d %d %d\n", direction, sequence, kind, len(body)-6)
		}
		if _, err := socket.WriteToUDPAddrPort(packet, target); err != nil {
			log.Fatal(err)
		}
	}
}

func printKCPWindow(direction string, packet []byte) {
	for len(packet) >= 24 {
		credit := binary.LittleEndian.Uint16(packet[6:8])
		una := binary.LittleEndian.Uint32(packet[16:20])
		length := binary.LittleEndian.Uint32(packet[20:24])
		if length > uint32(len(packet)-24) {
			log.Fatal("incomplete fixture KCP segment")
		}
		fmt.Printf("%s %d %d %d\n", direction, packet[4], credit, una)
		packet = packet[24+int(length):]
	}
	if len(packet) != 0 {
		log.Fatal("incomplete fixture KCP header")
	}
}
