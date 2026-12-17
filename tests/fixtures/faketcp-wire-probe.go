// Command faketcp-wire-probe prints the gopacket TCP vectors used by Mahoro's FakeTCP port.
package main

import (
	"encoding/hex"
	"fmt"
	"net"

	"github.com/metacubex/gopacket"
	"github.com/metacubex/gopacket/layers"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// encode serializes a segment the way transport/hysteria/conns/faketcp.TCPConn.WriteTo does.
func encode(src, dst string, sport, dport uint16, seq, ack uint32, window uint16, payload []byte) {
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport),
		Seq: seq, Ack: ack, Window: window, PSH: true, ACK: true,
	}
	srcIP, dstIP := net.ParseIP(src), net.ParseIP(dst)
	if dstIP.To4() != nil {
		check(tcp.SetNetworkLayerForChecksum(&layers.IPv4{Protocol: layers.IPProtocolTCP, SrcIP: srcIP.To4(), DstIP: dstIP.To4()}))
	} else {
		check(tcp.SetNetworkLayerForChecksum(&layers.IPv6{NextHeader: layers.IPProtocolTCP, SrcIP: srcIP.To16(), DstIP: dstIP.To16()}))
	}
	buf := gopacket.NewSerializeBuffer()
	check(gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &tcp, gopacket.Payload(payload)))
	fmt.Printf("encode|%s|%s|%d|%d|%d|%d|%d|%x|%x\n", src, dst, sport, dport, seq, ack, window, payload, buf.Bytes())
}

// decode reads a captured segment the way TCPConn.captureFlow does.
func decode(input string) {
	data, err := hex.DecodeString(input)
	check(err)
	packet := gopacket.NewPacket(data, layers.LayerTypeTCP, gopacket.DecodeOptions{NoCopy: true, Lazy: true})
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		fmt.Printf("decode|%s|none\n", input)
		return
	}
	flags := 0
	for bit, set := range []bool{tcp.FIN, tcp.SYN, tcp.RST, tcp.PSH, tcp.ACK, tcp.URG, tcp.ECE, tcp.CWR} {
		if set {
			flags |= 1 << bit
		}
	}
	fmt.Printf("decode|%s|%d|%d|%d|%d|%d|%x\n", input, tcp.SrcPort, tcp.DstPort, tcp.Seq, tcp.Ack, flags, tcp.Payload)
}

func pattern(n, step int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i * step)
	}
	return out
}

func main() {
	encode("127.0.0.1", "127.0.0.1", 40000, 443, 1, 2, 0x8000, nil)
	encode("192.0.2.10", "198.51.100.7", 65535, 1, 0xffffffff, 0x80000000, 0xffff, []byte{1})
	encode("10.0.0.1", "10.0.0.2", 51000, 8443, 123456789, 987654321, 0xa5a5, pattern(1200, 7))
	encode("::1", "::1", 443, 40000, 7, 9, 0x8001, []byte("hello"))
	encode("2001:db8::1", "fe80::1", 1, 65535, 0, 0xffffffff, 0xfffe, pattern(256, 1))
	encode("2001:db8::1", "2001:db8::2", 12345, 54321, 0x01020304, 0x05060708, 0x9abc, pattern(1452, 13))

	header := "9c40" + "01bb" + "00000064" + "000000c8"
	for _, input := range []string{
		"",
		header + "5010ffff00000000"[:6],
		header + "5012" + "ffff" + "0000" + "0000",
		header + "5018" + "8000" + "0000" + "0000" + "68656c6c6f",
		header + "4018" + "8000" + "0000" + "0000" + "68656c6c6f",
		header + "f018" + "8000" + "0000" + "0000" + "0102",
		header + "6018" + "8000" + "0000" + "0000" + "020405b4" + "7061796c6f6164",
		header + "6018" + "8000" + "0000" + "0000" + "02010000" + "7061796c6f6164",
		header + "6018" + "8000" + "0000" + "0000" + "080a0000" + "7061796c6f6164",
		header + "7008" + "8000" + "0000" + "0000" + "01010000" + "00000000" + "7a",
		header + "51ff" + "ffff" + "ffff" + "ffff",
		header + "5004" + "0000" + "0000" + "0000" + "00",
	} {
		decode(input)
	}
}
