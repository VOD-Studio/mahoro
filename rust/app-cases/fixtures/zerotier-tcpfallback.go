// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Record the pinned tcpfallback package with in-memory byte streams only.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	zt "github.com/metacubex/zerotier-go"
	tf "github.com/metacubex/zerotier-go/tcpfallback"
)

type row = map[string]any

var encoder = json.NewEncoder(os.Stdout)

func emit(value row) {
	if err := encoder.Encode(value); err != nil {
		panic(err)
	}
}

// Store repeated 0xa5 bytes as a count so boundary cases stay compact.
func blob(data []byte) []any {
	n := len(data)
	for n > 0 && data[n-1] == 0xa5 {
		n--
	}
	return []any{hex.EncodeToString(data[:n]), len(data) - n}
}

func decode(data []byte) {
	reader := bytes.NewReader(data)
	r, err := tf.ReadRecord(reader)
	v := row{"read": blob(data), "left": reader.Len()}
	if err != nil {
		v["error"] = err.Error()
	} else if r.Hello {
		v["hello"] = true
	} else {
		if r.Remote.IsValid() {
			v["remote"] = r.Remote.String()
		}
		v["packet"] = blob(r.Packet)
	}
	emit(v)
}

func records() {
	hello := tf.HelloRecord()
	emit(row{"hello": blob(hello)})
	for n := 0; n <= len(hello); n++ {
		decode(hello[:n])
	}
	for _, remote := range []string{"127.0.0.1:9993", "0.0.0.0:0", "[::1]:1", "[::ffff:10.1.2.3]:1234"} {
		for _, size := range []int{0, 1, 16, 17, zt.MaxPacketSize, 65528, 65529} {
			data, err := tf.EncodePacket(netip.MustParseAddrPort(remote), bytes.Repeat([]byte{0xa5}, size))
			v := row{"encode": remote, "size": size}
			if err != nil {
				v["error"] = err.Error()
			} else {
				v["wire"] = blob(data)
			}
			emit(v)
			if err == nil {
				decode(data)
			}
		}
	}
	for _, kind := range []byte{0, 4, 6, 25} {
		for _, n := range []int{0, 1, 3, 4, 5, 6, 7, 8, 18, 19, 20, zt.MaxPacketSize + 19, zt.MaxPacketSize + 20} {
			data := append([]byte{0xab, 0xcd, 0x00, byte(n >> 8), byte(n)}, bytes.Repeat([]byte{0xa5}, n)...)
			if n > 0 {
				data[5] = kind
			}
			decode(data)
		}
	}
	for _, enc := range []string{"170303000704", "170303000804c00002010000ff", "17030300140620010db80000000000000000000000010000ff", "17030300080012345678901234ffff"} {
		data, err := hex.DecodeString(enc)
		if err != nil {
			panic(err)
		}
		decode(data)
	}
}

func policy() {
	start := time.Unix(1_700_000_000, 0)
	for _, force := range []bool{false, true} {
		p := tf.NewPolicy(force)
		for _, e := range []struct {
			op string
			ms int64
		}{
			{"send", 61000}, {"start", 0}, {"send", 0}, {"send", 60000}, {"send", 60001},
			{"send", 62501}, {"send", 65002}, {"send", 125002}, {"send", 185003}, {"send", 245002},
			{"direct", 245003}, {"send", 248003}, {"send", 305003}, {"send", 305004}, {"send", 309004},
			{"stop", 310000}, {"send", 395000}, {"start", 400000}, {"send", 462501}, {"send", 465002},
		} {
			t := start.Add(time.Duration(e.ms) * time.Millisecond)
			var decision tf.Decision
			switch e.op {
			case "start":
				p.Reset(t)
			case "stop":
				p.Reset(time.Time{})
			case "direct":
				p.ObserveDirect(t)
			case "send":
				decision = p.ObserveSend(t)
			}
			emit(row{"op": e.op, "ms": e.ms, "force": p.Force(), "required": p.RelayRequired(t), "relay": decision.Relay, "connect": decision.Connect})
		}
	}
}

func main() {
	records()
	policy()
	// Global addresses below are data for pure scope checks. No sockets are opened.
	for i := 0; i < 256; i++ {
		addr := netip.MustParseAddrPort(fmt.Sprintf("%d.1.2.3:1", i))
		emit(row{"ip": addr.String(), "size": 17, "eligible": tf.Eligible(addr, 17), "direct": tf.DirectEvidence(addr, 17)})
	}
	for _, ip := range []string{
		"100.63.1.1", "100.64.0.1", "100.127.255.255", "100.128.0.1", "169.254.1.1",
		"172.15.1.1", "172.16.1.1", "172.31.1.1", "172.32.1.1", "192.168.1.1", "192.0.2.1",
		"198.18.1.1", "198.19.1.1", "198.20.1.1", "198.51.100.1", "203.0.113.1",
		"::", "::1", "::ffff:8.1.2.3", "::ffff:10.0.0.1", "2001:470::1", "2001:db8::1",
		"fc00::1", "fdff::1", "fe80::1", "febf::1", "fec0::1", "ff02::1",
	} {
		addr := netip.AddrPortFrom(netip.MustParseAddr(ip), 0)
		for _, size := range []int{16, 17} {
			emit(row{"ip": addr.String(), "size": size, "eligible": tf.Eligible(addr, size), "direct": tf.DirectEvidence(addr, size)})
		}
	}
}
