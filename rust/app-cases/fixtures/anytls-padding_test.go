package session

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/transport/anytls/padding"
)

type capturedRecords struct {
	net.Conn
	records []string
}

func hexField(data []byte) string { return "x" + hex.EncodeToString(data) }

func (c *capturedRecords) Write(record []byte) (int, error) {
	c.records = append(c.records, hexField(record))
	return len(record), nil
}

// Run as an overlay in the pinned Go session package to exercise its writeConn.
func TestMahoroAnyTLSPaddingVectors(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  []byte
	}{
		{"default", padding.DefaultPaddingScheme},
		{"empty", nil},
		{"missing-stop", []byte("0=30-30")},
		{"last-value", []byte("stop=no\nstop=+2\n0=7-8\n0=2-2\ninvalid")},
		{"invalid-last-stop", []byte("stop=3\nstop=3\r")},
		{"stop-wrap", []byte("stop=-1\n0=1-1")},
		{"stop-overflow", []byte("stop=9223372036854775808")},
		{"omitted-auth", []byte("stop=3\n00=10-10\n0=0-0,skip,4-5-6")},
		{"stop-zero", []byte("stop=0\n0=8-8")},
		{"raw-bytes", []byte("stop=3\n0=\xff,2-2\ncomment=\xff")},
	} {
		scheme := padding.NewPaddingFactory(test.raw)
		if scheme == nil {
			fmt.Printf("anytls-vector invalid %s %s\n", test.name, hexField(test.raw))
			continue
		}
		password := []byte("秘密\x00password")
		digest := sha256.Sum256(password)
		auth := make([]byte, 34)
		copy(auth, digest[:])
		if sizes := scheme.GenerateRecordPayloadSizes(0); len(sizes) != 0 {
			binary.BigEndian.PutUint16(auth[32:], uint16(sizes[0]))
			auth = append(auth, make([]byte, sizes[0])...)
		}
		fmt.Printf("anytls-vector auth %s %s %d %s %s %s\n",
			test.name, hexField(test.raw), scheme.Stop, scheme.Md5, hexField(password), hexField(auth))
	}
	for _, test := range []struct {
		name    string
		raw     string
		packet  uint32
		payload string
	}{
		{"no-rule", "stop=4\n2=8-8", 1, "fresh"},
		{"at-stop", "stop=2\n2=1-1,16-16", 2, "beyond"},
		{"padded", "stop=4\n1=12-12", 1, "abc"},
		{"header-wont-fit", "stop=4\n1=10-10", 1, "abcd"},
		{"header-only", "stop=4\n1=10-10", 1, "abc"},
		{"split", "stop=4\n1=3-3,4-4,15-15", 1, "abcdefghijk"},
		{"remaining", "stop=4\n1=2-2", 1, "after"},
		{"empty", "stop=4\n1=3-3", 1, ""},
		{"early-check", "stop=4\n1=3-3,c,10-10", 1, "abc"},
		{"late-check", "stop=4\n1=2-2,c,12-12,c,10-10", 1, "abc"},
		{"prepend-check", "stop=4\n1=c,15-15", 1, "hello"},
		{"pure-padding", "stop=4\n1=3-3,2-2,8-8", 1, "abc"},
		{"reversed-exclusive", "stop=4\n2=19-18", 2, "abc"},
		{"invalid-ranges", "stop=4\n2=bad,0-20, -5,-5-9,10-10-10,+12-12", 2, "abc"},
		{"duplicate-record", "stop=4\n1=9-9\n1=12-12\n01=100-100", 1, "abc"},
		{"noncanonical-record", "stop=4\n01=12-12\n+1=13-13", 1, "abc"},
	} {
		var options atomic.Pointer[padding.PaddingFactory]
		if !padding.UpdatePaddingScheme([]byte(test.raw), &options) {
			t.Fatal(test.name)
		}
		wire := &capturedRecords{}
		session := NewClientSession(wire, &options, "")
		session.pktCounter.Store(test.packet - 1)
		if n, err := session.writeConn([]byte(test.payload)); err != nil || n != len(test.payload) {
			t.Fatalf("%s: write = %d, %v", test.name, n, err)
		}
		fmt.Printf("anytls-vector record %s %s %d %s %s\n", test.name,
			hexField([]byte(test.raw)), test.packet, hexField([]byte(test.payload)), strings.Join(wire.records, ","))
	}
}
