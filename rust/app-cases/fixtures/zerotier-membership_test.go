// Loaded as a test-only overlay in the pinned iplink package so packet
// constructors, network state and the monotonic clock are shared with its tests.
package iplink

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"testing"
	"time"

	zt "github.com/metacubex/zerotier-go"
)

func TestMahoroMembership(t *testing.T) {
	const network = uint64(0x1122334455667788)
	addr := netip.MustParseAddr
	a, b := addr("192.0.2.10"), addr("fe80::10")
	router, router6 := addr("192.0.2.1"), addr("fe80::1")
	group, alias, group6 := addr("239.10.11.12"), addr("224.10.11.12"), addr("ff02::1011")
	sender := &recordingSender{address: zt.NewAddress(0x0102030405)}
	link, err := New(network, sender)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1500, 0)
	link.now = func() time.Time { return now }
	config := zt.NetworkConfigData{NetworkID: network, MTU: 1600, MulticastLimit: 32,
		Assigned: []netip.Prefix{netip.PrefixFrom(a, 24), netip.PrefixFrom(b, 64)}}
	if err := link.ApplyNetworkConfig(config); err != nil {
		t.Fatal(err)
	}
	step := func(kind string, packet []byte, n int) {
		sender.frames = nil
		var data []byte
		var err error
		switch kind {
		case "write":
			err = link.WritePacket(packet)
		case "receive":
			etherType := uint16(zt.EtherTypeIPv4)
			if packet[0]>>4 == 6 {
				etherType = zt.EtherTypeIPv6
			}
			data, err = link.HandleFrame(zt.Frame{NetworkID: network, EtherType: etherType, Payload: packet})
		case "wait":
			now = now.Add(time.Duration(n) * time.Millisecond)
			err = link.ProcessBackgroundTasks(now)
		case "limit":
			config.MulticastLimit = uint32(n)
			err = link.ApplyNetworkConfig(config)
		case "mtu":
			config.MTU = uint32(n)
			err = link.ApplyNetworkConfig(config)
		}
		result := ""
		if err != nil {
			result = err.Error()
		}
		groups := []uint64{}
		for g := range sender.subscriptions {
			groups = append(groups, g.MAC.Uint64())
		}
		sort.Slice(groups, func(i, j int) bool { return groups[i] < groups[j] })
		raw, err := json.Marshal([]any{kind, hex.EncodeToString(packet), n, result, len(sender.frames), data != nil, groups})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("MAHORO-STEP %s", raw)
	}
	write := func(packet []byte) { step("write", packet, 0) }
	receive := func(packet []byte) { step("receive", packet, 0) }
	join := legacyIGMPPacket(a, group, group, 0x16, 0, true)
	leave := legacyIGMPPacket(a, addr("224.0.0.2"), group, 0x17, 0, true)
	join6 := mldV1Packet(b, group6, group6, 131)
	leave6 := mldV1Packet(b, addr("ff02::2"), group6, 132)
	write(join)
	write(legacyIGMPPacket(a, alias, alias, 0x12, 0, false))
	write(leave)
	write(legacyIGMPPacket(a, addr("224.0.0.2"), alias, 0x17, 0, true))
	write(legacyIGMPPacket(netip.IPv4Unspecified(), group, group, 0x16, 0, false))
	write(legacyIGMPPacket(netip.IPv4Unspecified(), group, group, 0x12, 0, false))
	write(legacyIGMPPacket(netip.IPv4Unspecified(), addr("224.0.0.2"), group, 0x17, 0, true))
	write(leave)
	write(legacyIGMPPacket(router, group, group, 0x16, 0, true))
	write(join6)
	write(leave6)
	write(ipv6AtomicFragment(join6))
	write(leave6)
	for _, p := range [][]byte{join, join6, leave, leave6} {
		receive(p)
		receive(append(append([]byte(nil), p...), 1, 2, 3))
		invalid := append([]byte(nil), p...)
		invalid[len(p)-1] ^= 1
		write(invalid)
		receive(invalid)
	}
	for _, kind := range []byte{5, 6, 4, 6, 3, 1, 6, 2, 3, 5, 6, 99} {
		sources := []netip.Addr{router, addr("198.51.100.1")}
		if kind == 3 {
			sources = nil
		}
		write(igmpv3ReportPacket(a, group, kind, sources))
	}
	write(igmpv3ReportPacket(a, group, 5, []netip.Addr{addr("192.0.2.255")}))
	write(igmpv3ReportPacket(a, group, 5, []netip.Addr{addr("127.0.0.1")}))
	write(igmpv3ReportPacket(a, group, 5, []netip.Addr{addr("0.0.0.2")}))
	write(igmpv3ReportPacket(a, group, 5, []netip.Addr{router}))
	write(igmpv3ReportPacket(a, group, 6, []netip.Addr{router}))

	// Two MLDv2 records, the first deliberately unknown. A truncated final
	// source must prevent the entire report from taking effect.
	v2 := func(kind byte, malformed bool) []byte {
		dst := addr("ff02::16")
		body := make([]byte, 8+20+20+16)
		body[0], body[7], body[8], body[28], body[31] = 143, 2, 98, kind, 1
		copy(body[12:28], group6.AsSlice())
		copy(body[32:48], group6.AsSlice())
		copy(body[48:], router6.AsSlice())
		if malformed {
			body[31] = 2
		}
		binary.BigEndian.PutUint16(body[2:], icmpv6Checksum(b, dst, body))
		pkt := ipv6Packet(b, dst, 0, append([]byte{58, 0, 5, 2, 0, 0, 1, 0}, body...))
		pkt[7] = 1
		return pkt
	}
	write(v2(5, true))
	write(v2(5, false))
	write(v2(6, false))
	write(v2(1, false))
	write(v2(6, false))
	write(leave6)
	step("limit", nil, 0)
	write(join)
	write(join6)
	step("limit", nil, 32)
	step("wait", nil, 600000)
	receive(igmpV3GeneralQueryPacket(router, 10, 1, 3, []byte{9, 8, 7}))
	receive(mldGeneralQueryPacket(router6, 1000, 1, 5, true, nil))
	step("wait", nil, 3500)
	receive(igmpV3GeneralQueryPacket(router, 100, 3, 200, nil))
	step("wait", nil, 2000)
	step("wait", nil, 1000)
	write(join6)
	receive(mldGeneralQueryPacket(router6, 1000, 1, 2, true, nil))
	write(join6)
	step("wait", nil, 5000)
	write(join)
	step("mtu", nil, 1700)
}
