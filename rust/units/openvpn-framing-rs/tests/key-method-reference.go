package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func hexField(bytes []byte) string {
	if len(bytes) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", bytes)
}

func serverRecord(flags byte, strings [][]byte, tail []byte) []byte {
	output := append([]byte{0, 0, 0, 0, 2 | flags}, bytes.Repeat([]byte{0x11}, 32)...)
	output = append(output, bytes.Repeat([]byte{0x22}, 32)...)
	for _, text := range strings {
		output = binary.BigEndian.AppendUint16(output, uint16(len(text)))
		output = append(output, text...)
	}
	return append(output, tail...)
}

func main() {
	clients := []struct {
		name   string
		record openvpn.KeyMethod2Record
	}{
		{"empty", openvpn.KeyMethod2Record{}},
		{"credentials", openvpn.KeyMethod2Record{
			Options: "V4,dev-type tun,cipher AES-128-GCM", Username: "fixture-é",
			Password: "local-fixture-password", PeerInfo: "IV_VER=2.6\nIV_PROTO=990\n"}},
		{"long-options", openvpn.KeyMethod2Record{Options: strings.Repeat("a", 65540)}},
	}
	for _, entry := range clients {
		for i := range entry.record.Sources.Client.PreMaster {
			entry.record.Sources.Client.PreMaster[i] = byte(i)
		}
		for i := range entry.record.Sources.Client.Random1 {
			entry.record.Sources.Client.Random1[i] = 0x11
			entry.record.Sources.Client.Random2[i] = 0x22
		}
		wire, err := entry.record.MarshalClient()
		if err != nil {
			panic(err)
		}
		exact := "-"
		if entry.name != "long-options" {
			exact = hexField(wire)
		}
		fmt.Printf("client\t%s\t%d\t%x\t%s\n", entry.name, len(wire), sha256.Sum256(wire), exact)
	}
	servers := []struct {
		name  string
		input []byte
	}{
		{"complete", serverRecord(0, [][]byte{[]byte("V4,dev-type tun\x00"), []byte("server-user\x00"),
			[]byte("fixture-secret\x00"), []byte("IV_PROTO=990\n\x00")}, []byte("PUSH_REPLY,peer-id 7\x00"))},
		{"empty-optionals", serverRecord(0, [][]byte{[]byte("V4\x00"), nil, nil, nil}, nil)},
		{"no-nul-options", serverRecord(0, [][]byte{[]byte("V4"), nil, nil, nil}, nil)},
		{"short-push", serverRecord(0x40, [][]byte{[]byte("V4\x00")}, []byte("PUSH_REPLY,peer-id 1\x00"))},
		{"short-auth", serverRecord(0, [][]byte{[]byte("V4\x00"), nil}, []byte("AUTH_FAILED,fixture\x00"))},
	}
	for _, entry := range servers {
		record, consumed, err := openvpn.ParseServerKeyMethod2RecordConsumed(entry.input)
		if err != nil {
			panic(err)
		}
		_, fullLength := openvpn.RecordComplete(entry.input)
		for size := 0; size < fullLength; size++ {
			if complete, _ := openvpn.RecordComplete(entry.input[:size]); complete {
				panic("partial record was mistaken for a complete response")
			}
		}
		fmt.Printf("server\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
			entry.name, hexField(entry.input), fullLength, hexField([]byte(record.Options)),
			hexField([]byte(record.Username)), hexField([]byte(record.Password)), hexField([]byte(record.PeerInfo)),
			hexField(entry.input[consumed:]))
	}
}
