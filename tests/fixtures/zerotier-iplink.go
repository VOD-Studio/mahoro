// Capture two local, in-memory ZeroTier IP links doing address resolution.
// No external routes, adapters, controller or network connections are used.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"

	zt "github.com/metacubex/zerotier-go"
	"github.com/metacubex/zerotier-go/iplink"
)

const networkID = uint64(0x1122334455667788)

var output = json.NewEncoder(os.Stdout)

type node struct {
	id   zt.Address
	link *iplink.Link
	sent []zt.Frame
}

func (n *node) Address() zt.Address { return n.id }
func (n *node) SendFrame(network uint64, destination zt.MAC, etherType uint16, payload []byte) error {
	n.sent = append(n.sent, zt.Frame{NetworkID: network, Source: zt.MACForAddress(n.id, network), Destination: destination, EtherType: etherType, Payload: append([]byte(nil), payload...)})
	return nil
}
func wire(f zt.Frame) []any {
	return []any{f.NetworkID, f.Source.Uint64(), f.Destination.Uint64(), f.EtherType, hex.EncodeToString(f.Payload)}
}
func (n *node) record(kind string, input any, packet []byte, err error) []zt.Frame {
	rows := [][]any{}
	for _, f := range n.sent {
		rows = append(rows, wire(f))
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	var up any
	if packet != nil {
		up = hex.EncodeToString(packet)
	}
	if e := output.Encode([]any{n.id.Uint64(), kind, input, msg, up, rows}); e != nil {
		panic(e)
	}
	frames := n.sent
	n.sent = nil
	return frames
}
func newNode(id uint64, addresses ...string) *node {
	n := &node{id: zt.NewAddress(id)}
	var err error
	n.link, err = iplink.New(networkID, n)
	if err != nil {
		panic(err)
	}
	config := zt.NetworkConfigData{
		NetworkID: networkID, Flags: zt.NetworkConfigFlagEnableBroadcast | zt.NetworkConfigFlagEnableIPv6NDPEmulation,
		MulticastLimit: 8, MTU: 1280,
	}
	for _, s := range addresses {
		config.Assigned = append(config.Assigned, netip.MustParsePrefix(s))
	}
	err = n.link.ApplyNetworkConfig(config)
	n.record("config", addresses, nil, err)
	return n
}
func (n *node) write(data []byte) []zt.Frame {
	err := n.link.WritePacket(data)
	return n.record("write", hex.EncodeToString(data), nil, err)
}
func (n *node) handle(f zt.Frame) []zt.Frame {
	data, err := n.link.HandleFrame(f)
	return n.record("handle", wire(f), data, err)
}
func packet(a, b string, tag byte) []byte {
	src, dst := netip.MustParseAddr(a), netip.MustParseAddr(b)
	var p []byte
	if src.Is4() {
		p = make([]byte, 23)
		p[0], p[3], p[8], p[9] = 0x45, 23, 64, 17
		copy(p[12:], src.AsSlice())
		copy(p[16:], dst.AsSlice())
	} else {
		p = make([]byte, 43)
		p[0], p[5], p[6], p[7] = 0x60, 3, 17, 64
		copy(p[8:], src.AsSlice())
		copy(p[24:], dst.AsSlice())
	}
	copy(p[len(p)-3:], []byte{0, tag, 255})
	return p
}
func main() {
	a, b := uint64(0x0102030405), uint64(0x123456789a)
	v4a, v4b := "192.0.2.1", "192.0.2.2"
	v6a, v6b := "2001:db8::11", "2001:db8::22"
	rfcA, rfcB := zt.RFC4193Address(networkID, zt.NewAddress(a)), zt.RFC4193Address(networkID, zt.NewAddress(b))
	planeA, planeB := zt.SixPlaneAddress(networkID, zt.NewAddress(a)), zt.SixPlaneAddress(networkID, zt.NewAddress(b))
	left := newNode(a, v4a+"/24", v6a+"/64", rfcA.String(), planeA.String(), "192.0.2.7/24")
	right := newNode(b, v4b+"/24", v6b+"/64", rfcB.String(), planeB.String())
	for _, pair := range [][2]string{{v4a, v4b}, {v6a, v6b}} {
		request := left.write(packet(pair[0], pair[1], 1))[0]
		left.write(packet(pair[0], pair[1], 2))
		wrong := request
		wrong.NetworkID++
		right.handle(wrong)
		wrong = request
		wrong.Source = zt.NewMAC(request.Source.Uint64() ^ 1)
		right.handle(wrong)
		if request.EtherType == zt.EtherTypeIPv6 {
			wrong = request
			wrong.Payload = append([]byte(nil), request.Payload...)
			wrong.Payload[7] = 64
			right.handle(wrong)
			wrong.Payload[7] = 255
			wrong.Payload[42] ^= 1
			right.handle(wrong)
			for _, next := range []byte{0, 60, 44, 43} {
				extended := request
				extended.Payload = append([]byte(nil), request.Payload[:40]...)
				extended.Payload[6] = next
				extended.Payload[5] += 8
				extended.Payload = append(extended.Payload, 58, 0, 0, 0, 0, 0, 0, 0)
				extended.Payload = append(extended.Payload, request.Payload[40:]...)
				right.handle(extended)
			}
		} else {
			for _, index := range []int{0, 2, 4, 5, 6, 7} {
				wrong = request
				wrong.Payload = append([]byte(nil), request.Payload...)
				wrong.Payload[index] ^= 16
				right.handle(wrong)
			}
		}
		reply := right.handle(request)[0]
		for _, delivered := range left.handle(reply) {
			right.handle(delivered)
		}
		right.handle(left.write(packet(pair[0], pair[1], 3))[0])
		left.handle(right.write(packet(pair[1], pair[0], 4))[0])
	}
	left.write(packet("192.0.2.7", "192.0.2.99", 5))
	left.write(packet(v4a, "192.0.2.255", 6))
	left.write(packet(v4a, "255.255.255.255", 7))
	left.write(packet(v4a, "239.255.1.2", 8))
	left.write(packet(v6a, "ff02::1", 9))
	left.write(packet(v6a, "ff01::1", 10))
	left.write(packet(v6a, "ff22::1", 11))
	left.write(packet(v6a, "2001:db8:55::1", 12))
	left.write(packet(v4a, "198.51.100.1", 13))
	left.write(packet(rfcA.Addr().String(), rfcB.Addr().String(), 14))
	left.write(packet(planeA.Addr().String(), planeB.Addr().String(), 15))
	for _, len_ := range []int{0, 1, 19, 20, 39, 40, 41, 1281} {
		data := make([]byte, len_)
		if len_ > 0 {
			data[0] = 0x60
		}
		left.write(data)
	}
	for _, first := range []byte{0x44, 0x4f, 0x45, 0x50} {
		data := packet(v4a, v4b, 16)
		data[0] = first
		binary.BigEndian.PutUint16(data[2:4], 22)
		left.write(data)
	}
}
