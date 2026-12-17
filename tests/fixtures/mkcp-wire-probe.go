// Copy this as parity_test.go next to the pinned mKCP codec sources and run go test -v.
package mkcp

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Fix the nonce for the fixture while keeping the reference writer and AES-GCM implementation.
type parityAEAD struct{ cipher.AEAD }

func (a parityAEAD) Seal(dst, nonce, plain, extra []byte) []byte {
	copy(nonce, []byte("nonce-vector"))
	return a.AEAD.Seal(dst, nonce, plain, extra)
}

func parityHeader(name string) packetHeader {
	switch strings.ToLower(name) {
	case "srtp":
		return &srtpHeader{header: 0xb5e8, number: 65535}
	case "utp":
		return &utpHeader{header: 1, connectionID: 0x3456}
	case "wechat-video":
		return &wechatVideoHeader{sn: 0xffffffff}
	case "dtls":
		return &dtlsHeader{epoch: 0x1234, sequence: 0xffffffff, length: 95}
	default:
		return newPacketHeader(name)
	}
}

func TestWireVectors(t *testing.T) {
	data := func(payload []byte) *dataSegment {
		return &dataSegment{conv: 0x1234, option: segmentOptionClose, timestamp: 0x11223344,
			number: 0x04050607, sendingNext: 0x12345678, payload: payload}
	}
	ack := &ackSegment{conv: 0x1234, receivingWindow: 4096, receivingNext: 7,
		timestamp: 0xf1f2f3f4, numberList: []uint32{2, 8, 0xffffffff}}
	ping := &cmdOnlySegment{conv: 0x1234, cmd: commandPing, sendingNext: 97, receivingNext: 3, peerRTO: 125}
	terminate := &cmdOnlySegment{conv: 0x1234, cmd: commandTerminate, option: segmentOptionClose, peerRTO: 125}
	unknown := &cmdOnlySegment{conv: 0x1234, cmd: 0xFE, option: 0x80, sendingNext: 97, peerRTO: 125}
	const seed = "fixture-seed"
	encode := func(seg segment) []byte {
		b := make([]byte, seg.byteSize())
		seg.serialize(b)
		return b
	}
	record := func(name, seed, header string, packet []byte) {
		cfg := Config{Seed: seed, Header: header}
		security, err := cfg.security()
		if err != nil {
			t.Fatal(err)
		}
		decoder := packetReader{security: security, header: cfg.packetHeader()}
		segments := decoder.read(append([]byte(nil), packet...))
		var normalized []byte
		for _, seg := range segments {
			normalized = append(normalized, encode(seg)...)
		}
		fmt.Printf("MKCP_VECTOR %s|%s|%s|%s|%s|%d\n", name, seed, header,
			hex.EncodeToString(packet), hex.EncodeToString(normalized), len(segments))
	}
	for _, item := range []struct {
		name, seed, header string
		seg                segment
	}{
		{"empty-data", "", "none", data(nil)},
		{"one-byte", "", "none", data([]byte{1})},
		{"two-bytes", "", "none", data([]byte{2, 3})},
		{"three-bytes", "", "none", data([]byte{4, 5, 6})},
		{"srtp-ack", "", "srtp", ack},
		{"utp-ping", "", "utp", ping},
		{"wechat-terminate", "", "wechat-video", terminate},
		{"dtls-unknown", "", "dtls", unknown},
		{"wireguard-data", seed, "wireguard", data([]byte("seeded data"))},
		{"seeded-ack", seed, "none", ack},
		{"seeded-ping", seed, "DTLS", ping},
		{"unknown-header", "", "other", ping},
	} {
		cfg := Config{Seed: item.seed, Header: item.header}
		security, err := cfg.security()
		if err != nil {
			t.Fatal(err)
		}
		if security.NonceSize() > 0 {
			security = parityAEAD{security}
		}
		var output bytes.Buffer
		writer := packetWriter{security: security, header: parityHeader(item.header), writer: &output}
		if err := writer.writeSegment(item.seg); err != nil {
			t.Fatal(err)
		}
		record(item.name, item.seed, item.header, output.Bytes())
	}
	auth := newSimpleAuthenticator()
	bundle := append(encode(ack), encode(ping)...)
	record("bundle", "", "none", auth.Seal(nil, nil, bundle, nil))
	record("short-tail", "", "none", auth.Seal(nil, nil, append(bundle, 0x12, 0x34, 1, 0), nil))
	broken := auth.Seal(nil, nil, encode(ack), nil)
	broken[0] ^= 1
	record("bad-checksum", "", "none", broken)
	short := encode(data([]byte{1, 2, 3}))
	record("short-segment", "", "none", auth.Seal(nil, nil, short[:len(short)-1], nil))
	record("short-wireguard", "", "wireguard", []byte{4, 0, 0, 0})
}
