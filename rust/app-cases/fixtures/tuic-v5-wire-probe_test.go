package v5

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	M "github.com/metacubex/sing/common/metadata"
)

// Run as an overlay in the pinned TUIC v5 package; lines starting with TUICV5| are the vectors.
func TestMahoroTuicV5WireProbe(t *testing.T) {
	emit := func(fields ...any) {
		parts := make([]string, len(fields))
		for i, field := range fields {
			parts[i] = fmt.Sprint(field)
		}
		fmt.Println("TUICV5|" + strings.Join(parts, "|"))
	}
	encode := func(write func(BufferedWriter) error) string {
		var buf bytes.Buffer
		if err := write(&buf); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(buf.Bytes())
	}
	emit("overhead", PacketOverHead, MaxFragSize)

	var uuid [16]byte
	var token [32]byte
	for i := range uuid {
		uuid[i] = byte(i * 17)
	}
	for i := range token {
		token[i] = byte(i)
	}
	emit("encode", "authenticate", encode(NewAuthenticate(uuid, token).WriteTo))
	emit("encode", "dissociate", encode(NewDissociate(0xbeef).WriteTo))
	emit("encode", "heartbeat", encode(NewHeartbeat().WriteTo))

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
	none := v4
	none.TYPE = AtypNone
	emit("encode", "packet", encode(NewPacket(0x1234, 0xabcd, 1, 0, 3, v4, []byte("abc")).WriteTo))
	emit("encode", "packet-none", encode(NewPacket(1, 2, 3, 1, 3, none, []byte("abc")).WriteTo))
	emit("encode", "packet-size-mismatch", encode(NewPacket(1, 2, 1, 0, 5, v4, []byte("abc")).WriteTo))

	for _, input := range []string{
		"",
		"05",
		"0502",
		"0501",
		"0509",
		"050212",
		"05021234abcd0100000301c000020100356162",
		"05021234abcd01000003",
		"05021234abcd0100000301c0000201",
		"05021234abcd0100000301c00002010035",
		"05021234abcd0100000301c000020100356162",
		"05021234abcd0100000301c0000201003561626364",
		"05021234abcd0100000002200109b8000000000000000000000001ffff616263",
		"05021234abcd010000030b6578616d706c652e636f6d0050616263",
		"05021234abcd01000003000b6578616d706c652e636f6d0050616263",
		"05021234000202010003ff616263",
		"0502123400020201000303ff616263",
		"0502123400020201000307abcd616263",
		"0402000100020100000001000000000000",
		"05020001000201000000000000",
		"050200010002010000050100000000",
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
		emit("decode", input, "ok", describe(&packet), hex.EncodeToString(reader.Bytes()))
	}

	defrag := func(name string, steps []Packet) {
		var fragger deFragger
		for i := range steps {
			step := steps[i]
			if packet := fragger.Feed(&step); packet != nil {
				emit("defrag", name, i, describe(packet))
			} else {
				emit("defrag", name, i, "nil")
			}
		}
	}
	v6 := NewAddressAddrPort(netip.MustParseAddrPort("[2001:db8::1]:443"))
	frag := func(pkt uint16, total, id uint8, address Address, data string) Packet {
		return NewPacket(9, pkt, total, id, uint16(len(data)), address, []byte(data))
	}
	defrag("single", []Packet{frag(1, 1, 0, v4, "one"), NewPacket(9, 1, 1, 0, 7, v4, []byte("abc"))})
	defrag("zero-total", []Packet{frag(1, 0, 5, v4, "zero")})
	defrag("ordered", []Packet{frag(2, 3, 0, v6, "ab"), frag(2, 3, 1, none, "cd"), frag(2, 3, 2, none, "e")})
	defrag("reversed", []Packet{frag(3, 3, 2, none, "e"), frag(3, 3, 0, v4, "ab"), frag(3, 3, 1, none, "cd")})
	defrag("duplicate", []Packet{frag(4, 2, 0, v4, "ab"), frag(4, 2, 0, v4, "xx"), frag(4, 2, 1, none, "cd")})
	defrag("out-of-range", []Packet{frag(5, 2, 2, v4, "ab"), frag(5, 2, 3, v4, "cd")})
	defrag("total-change", []Packet{frag(6, 3, 0, v4, "ab"), frag(6, 2, 1, none, "cd"), frag(6, 2, 0, v6, "xy")})
	defrag("interleaved", []Packet{frag(7, 2, 0, v4, "a1"), frag(8, 2, 0, v6, "b1"), frag(7, 2, 1, none, "a2"), frag(8, 2, 1, none, "b2")})
	defrag("reuse", []Packet{frag(9, 2, 0, v4, "ab"), frag(9, 2, 1, none, "cd"), frag(9, 2, 1, none, "ef"), frag(9, 2, 0, v4, "gh")})
	defrag("none-first", []Packet{frag(10, 2, 1, v4, "cd"), frag(10, 2, 0, none, "ab")})

	client, server := quicPair(t)
	defer client.CloseWithError(0, "")
	for _, test := range []struct {
		name     string
		address  Address
		payload  int
		fragSize int
	}{
		{"three", v4, 10, 4},
		{"exact", v6, 8, 4},
		{"single", v4, 3, 4},
		{"empty", v4, 0, 4},
		{"wrapped-count", v4, 257, 1},
	} {
		payload := make([]byte, test.payload)
		for i := range payload {
			payload[i] = byte(i)
		}
		// Read while sending so the receive queue never drops a fragment.
		received := make(chan []string, 1)
		go func() {
			var datagrams []string
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				datagram, err := server.ReceiveDatagram(ctx)
				cancel()
				if err != nil || string(datagram) == "end" {
					received <- datagrams
					return
				}
				datagrams = append(datagrams, hex.EncodeToString(datagram))
			}
		}()
		var buf bytes.Buffer
		if err := fragWriteNative(client, NewPacket(0x0102, 0x0304, 1, 0, uint16(len(payload)), test.address, payload), &buf, test.fragSize); err != nil {
			t.Fatal(err)
		}
		if err := client.SendDatagram([]byte("end")); err != nil {
			t.Fatal(err)
		}
		datagrams := <-received
		emit("frags", test.name, test.payload, test.fragSize, len(datagrams))
		for _, datagram := range datagrams {
			emit("frag", test.name, datagram)
		}
	}
}

func describe(packet *Packet) string {
	return fmt.Sprintf("%02x,%d,%d,%d,%d,%d,%d,%s,%d,%s", packet.VER, packet.TYPE, packet.ASSOC_ID, packet.PKT_ID,
		packet.FRAG_TOTAL, packet.FRAG_ID, packet.SIZE, hex.EncodeToString(packet.ADDR.ADDR), packet.ADDR.TYPE,
		fmt.Sprintf("%d:%s", packet.ADDR.PORT, hex.EncodeToString(packet.DATA)))
}

func quicPair(t *testing.T) (*quic.Conn, *quic.Conn) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	config := &quic.Config{EnableDatagrams: true}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}, config)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := listener.Accept(context.Background())
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := quic.DialAddr(context.Background(), listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, config)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server := <-accepted:
		return client, server
	case <-time.After(5 * time.Second):
		t.Fatal(errors.New("accept timed out"))
	}
	return nil, nil
}
