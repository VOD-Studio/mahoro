// Observe one missing original on a synthetic local Kcptun carrier.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/metacubex/kcp-go"
	"github.com/metacubex/mihomo/transport/kcptun"
)

const (
	testKey    = "local kcptun listener fixture key"
	retryDelay = 600 * time.Millisecond
)

type packetOpener interface {
	NonceSize() int
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

type segment struct {
	command       byte
	sequence, una uint32
}

func openPacket(opener packetOpener, packet []byte) (uint32, bool, []segment) {
	nonceSize := opener.NonceSize()
	if len(packet) < nonceSize {
		log.Fatal("fixture Kcptun nonce is incomplete")
	}
	body, err := opener.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
	if err != nil || len(body) < 6 {
		log.Fatal("fixture could not authenticate the Kcptun datagram")
	}
	sequence := binary.LittleEndian.Uint32(body[:4])
	flag := binary.LittleEndian.Uint16(body[4:6])
	if flag == 0xf2 {
		return sequence, false, nil
	}
	if flag != 0xf1 || len(body) < 8 || int(binary.LittleEndian.Uint16(body[6:8])) != len(body)-6 {
		log.Fatal("fixture expected an ordinary FEC data or parity datagram")
	}
	var segments []segment
	for payload := body[8:]; len(payload) > 0; {
		if len(payload) < kcp.IKCP_OVERHEAD {
			log.Fatal("fixture KCP segment header is incomplete")
		}
		size := binary.LittleEndian.Uint32(payload[20:24])
		if size > uint32(len(payload)-kcp.IKCP_OVERHEAD) {
			log.Fatal("fixture KCP segment payload is incomplete")
		}
		segments = append(segments, segment{
			command:  payload[4],
			sequence: binary.LittleEndian.Uint32(payload[12:16]),
			una:      binary.LittleEndian.Uint32(payload[16:20]),
		})
		payload = payload[kcp.IKCP_OVERHEAD+int(size):]
	}
	return sequence, true, segments
}

type omission struct {
	fec, kcp  uint32
	parity    bool
	recovered bool
	forwarded bool
	retry     []byte
	release   time.Time
}

func main() {
	if len(os.Args) != 3 || (os.Args[2] != "client" && os.Args[2] != "server") {
		log.Fatal("expected a loopback server address and the sending side for the loss")
	}
	server, err := netip.ParseAddrPort(os.Args[1])
	if err != nil || !server.Addr().IsLoopback() || !server.Addr().Is4() {
		log.Fatal("the fixture requires an IPv4 loopback server")
	}
	omitClient := os.Args[2] == "client"
	config := kcptun.Config{Key: testKey, Crypt: "aes-128-gcm"}
	opener := config.NewBlock().(packetOpener)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()
	fmt.Println(socket.LocalAddr())

	send := func(packet []byte, target netip.AddrPort) {
		if _, err := socket.WriteToUDPAddrPort(packet, target); err != nil {
			log.Fatal(err)
		}
	}
	end := time.Now().Add(16 * time.Second)
	var client netip.AddrPort
	var prefix uint16
	var lastPush uint32
	var sentPush bool
	var lost *omission
	var buffer [1500]byte
	for time.Now().Before(end) {
		deadline := end
		if lost != nil && lost.retry != nil {
			if !time.Now().Before(lost.release) {
				target := client
				if omitClient {
					target = server
				}
				if !lost.parity {
					log.Fatal("fixture original was selected without its companion parity")
				}
				send(lost.retry, target)
				lost.retry = nil
				lost.forwarded = true
				fmt.Printf("retransmitted %d\n", lost.kcp)
			} else {
				deadline = lost.release
			}
		}
		socket.SetReadDeadline(deadline)
		size, source, err := socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			log.Fatal(err)
		}

		fromClient := source != server
		target := client
		if fromClient {
			if !source.Addr().IsLoopback() || (client.IsValid() && source != client) {
				log.Fatal("fixture accepts one loopback KCP carrier")
			}
			client = source
			target = server
		}

		packet := buffer[:size]
		fec, data, segments := openPacket(opener, packet)
		fromSender := fromClient == omitClient
		group, dataShards := uint32(13), uint32(10)
		if fromSender {
			group, dataShards = 5, 3
		}
		if (fec%group < dataShards) != data {
			log.Fatalf("configured send layout changed for FEC sequence %d", fec)
		}

		if fromSender {
			if fec < 10 {
				prefix |= 1 << fec
			}
			pushes := 0
			var push uint32
			for _, part := range segments {
				if part.command == kcp.IKCP_CMD_PUSH {
					pushes++
					push = part.sequence
				}
			}
			if lost == nil && prefix == 0x3ff && fec >= 10 && fec%5 == 1 && pushes == 1 &&
				(!sentPush || int32(push-lastPush) > 0) {
				lost = &omission{fec: fec, kcp: push}
				fmt.Printf("withheld %d %d\n", lost.fec, lost.kcp)
				continue
			}
			if lost != nil && !lost.forwarded && !lost.recovered && pushes > 0 {
				for _, part := range segments {
					if part.command == kcp.IKCP_CMD_PUSH && part.sequence == lost.kcp {
						if pushes != 1 {
							log.Fatal("fixture retry coalesced unrelated application data")
						}
						if lost.retry == nil {
							lost.retry = bytes.Clone(packet)
							lost.release = time.Now().Add(retryDelay)
						}
						break
					}
				}
				if pushes == 1 && push == lost.kcp {
					continue
				}
			}
			if pushes > 0 && (!sentPush || int32(push-lastPush) > 0) {
				lastPush, sentPush = push, true
			}
			send(packet, target)
			if lost != nil && !data && fec/5 == lost.fec/5 && !lost.parity {
				lost.parity = true
				fmt.Printf("parity %d\n", fec)
			}
			continue
		}

		if lost != nil && !lost.forwarded && !lost.recovered {
			for _, part := range segments {
				if int32(part.una-lost.kcp) > 0 || (part.command == kcp.IKCP_CMD_ACK && part.sequence == lost.kcp) {
					if !lost.parity {
						log.Fatal("fixture acknowledged a missing original before its parity")
					}
					lost.recovered = true
					lost.retry = nil
					fmt.Printf("recovered %d\n", lost.kcp)
					break
				}
			}
		}
		send(packet, target)
	}
}
