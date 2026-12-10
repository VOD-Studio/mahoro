package v4

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
)

// Run as an overlay in the pinned TUIC v4 package; lines starting with TUICV4| are the vectors.
func TestMahoroTuicV4WireProbe(t *testing.T) {
	emit := func(fields ...any) {
		parts := make([]string, len(fields))
		for i, field := range fields {
			parts[i] = fmt.Sprint(field)
		}
		fmt.Println("TUICV4|" + strings.Join(parts, "|"))
	}
	encode := func(write func(BufferedWriter) error) string {
		var buf bytes.Buffer
		if err := write(&buf); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(buf.Bytes())
	}
	emit("overhead", PacketOverHead)

	for _, token := range []string{"", "fixture-token", "\u5bc6\u7801", strings.Repeat("t", 200)} {
		tkn := GenTKN(token)
		emit("token", hex.EncodeToString([]byte(token)), hex.EncodeToString(tkn[:]))
	}
	emit("encode", "authenticate", encode(NewAuthenticate(GenTKN("fixture-token")).WriteTo))
	emit("encode", "dissociate", encode(NewDissociate(0xdeadbeef).WriteTo))
	emit("encode", "heartbeat", encode(NewHeartbeat().WriteTo))
	emit("encode", "response-succeed", encode(NewResponseSucceed().WriteTo))
	emit("encode", "response-failed", encode(NewResponseFailed().WriteTo))

	long := strings.Repeat("a", 255)
	for _, target := range []struct {
		host string
		ip   string
		port uint16
	}{
		{"", "192.0.2.1", 443},
		{"", "2001:db8::1", 8443},
		{"", "::ffff:192.0.2.1", 53},
		{"example.com", "", 80},
		{"example.com", "192.0.2.1", 80},
		{"", "", 0},
		{long, "", 65535},
		{long + "b", "", 1},
	} {
		metadata := &C.Metadata{Host: target.host, DstPort: target.port}
		if target.ip != "" {
			metadata.DstIP = netip.MustParseAddr(target.ip)
		}
		emit("connect", target.host, target.ip, target.port, encode(NewConnect(NewAddress(metadata)).WriteTo))
	}

	for _, addr := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 53},
		&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53},
		&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 65535},
		&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 5353, Zone: "eth0"},
		M.ParseSocksaddr("[::ffff:198.51.100.7]:7"),
	} {
		address, err := NewAddressNetAddr(addr)
		if err != nil {
			t.Fatal(err)
		}
		emit("socket", addr.String(), encode(address.WriteTo))
	}

	v4 := NewAddressAddrPort(netip.MustParseAddrPort("192.0.2.1:53"))
	v6 := NewAddressAddrPort(netip.MustParseAddrPort("[2001:db8::1]:443"))
	domain := NewAddress(&C.Metadata{Host: "example.com", DstPort: 80})
	emit("encode", "packet", encode(NewPacket(0x12345678, 3, v4, []byte("abc")).WriteTo))
	emit("encode", "packet-empty", encode(NewPacket(0, 0, v6, nil).WriteTo))
	emit("encode", "packet-domain", encode(NewPacket(0xffffffff, 2, domain, []byte("hi")).WriteTo))
	emit("encode", "packet-size-mismatch", encode(NewPacket(1, 5, v4, []byte("abc")).WriteTo))

	for _, input := range []string{
		"",
		"04",
		"0401",
		"04ff",
		"0409",
		"0402",
		"040212",
		"0402deadbeef",
		"0402deadbeef00",
		"0402deadbeef0003",
		"0402deadbeef000301c00002",
		"0402deadbeef000301c0000201",
		"0402deadbeef000301c000020100",
		"0402deadbeef000301c00002010035",
		"0402deadbeef000301c000020100356162",
		"0402deadbeef000301c00002010035616263",
		"0402deadbeef000301c0000201003561626364",
		"0502deadbeef000301c00002010035616263",
		"0402000000010000022001",
		"04020000000100000220010db800000000000000000000000101bb",
		"040200000002000200" + "0b6578616d706c652e636f6d" + "00506869",
		"04020000000300010000005078",
		"040200000003000100",
		"04020000000400010900356162",
		"0402000000050001ff003561",
		"0402000000060000ff",
	} {
		data, err := hex.DecodeString(input)
		if err != nil {
			t.Fatal(err)
		}
		reader := bytes.NewBuffer(data)
		packet, err := ReadPacket(reader)
		if err != nil {
			emit("decode", input, "err", err.Error())
			continue
		}
		emit("decode", input, "ok", describe(&packet), encode(packet.WriteTo), hex.EncodeToString(reader.Bytes()))
	}

	for _, input := range []string{
		"",
		"04",
		"0400",
		"0402",
		"04ff",
		"04ff00",
		"04ff01",
		"04ffff",
		"05ff00aa",
	} {
		data, err := hex.DecodeString(input)
		if err != nil {
			t.Fatal(err)
		}
		reader := bytes.NewBuffer(data)
		response, err := ReadResponse(reader)
		if err != nil {
			emit("response", input, "err", err.Error())
			continue
		}
		emit("response", input, "ok", response.REP, response.IsSucceed(), response.IsFailed(), hex.EncodeToString(reader.Bytes()))
	}
}

func describe(packet *Packet) string {
	return fmt.Sprintf("%02x,%d,%d,%d,%s,%d,%d:%s", packet.VER, packet.TYPE, packet.ASSOC_ID, packet.LEN,
		hex.EncodeToString(packet.ADDR.ADDR), packet.ADDR.TYPE, packet.ADDR.PORT, hex.EncodeToString(packet.DATA))
}
