// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Capture the validation sequence without opening any sockets.
package main

import (
	"encoding/json"
	"os"

	t "github.com/metacubex/zerotier-go/transport"
)

func message(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func main() {
	output := json.NewEncoder(os.Stdout)
	emit := func(v any) {
		if err := output.Encode(v); err != nil {
			panic(err)
		}
	}
	for _, text := range []string{"", "auto", "disable", "disabled", "force", "debug", "info", "Auto", "FORCE", " disable", "force ", "\a\b\n\r\t\v\f\x1f\x7f\x00'\"\\", "回退", "\u00A0\u200D\u2028\U000E0001\u0301"} {
		mode, err := t.ParseTCPFallbackMode(text)
		var level t.LogLevel
		levelErr := level.UnmarshalText([]byte(text))
		emit([]any{"parse", text, mode.String(), message(err), level.String(), message(levelErr)})
	}
	for _, id := range []uint8{0, 1, 2, 3, 255} {
		emit([]any{"format", id, t.TCPFallbackMode(id).String(), t.LogLevel(id).String()})
	}
	check := func(c t.Config) {
		err := t.ValidateConfig(c)
		tr, newErr := t.New(c)
		if message(err) != message(newErr) {
			panic("New and ValidateConfig disagree")
		}
		if tr != nil {
			tr.Close()
		}
		emit([]any{"config", c.Dialer != nil, c.SharedUDP, c.RequireSharedUDP, c.PrimaryPort, c.SecondaryPort, uint8(c.TCPFallbackMode), c.TCPFallbackRelay, message(err)})
	}
	check(t.Config{RequireSharedUDP: true, PrimaryPort: -1})
	for _, flags := range []int{0, 1, 2, 3} {
		for _, mode := range []t.TCPFallbackMode{t.TCPFallbackAuto, t.TCPFallbackForce, t.TCPFallbackDisabled, 255} {
			for _, ports := range [][2]int{{0, -1}, {0, 0}, {-1, -2}, {65536, 0}, {0, -2}, {0, 65536}, {1, 1}, {65535, 65534}, {9993, -1}} {
				check(t.Config{Dialer: t.NetDialer{}, SharedUDP: flags&1 != 0, RequireSharedUDP: flags&2 != 0, PrimaryPort: ports[0], SecondaryPort: ports[1], TCPFallbackMode: mode})
			}
		}
	}
	for _, relay := range []string{"", ":", "relay", ":80", "a:", "a:0", "a:01", "a:+1", "a:-1", "a:443x", "a:65535", "a:65536", "a:18446744073709551616", "a:1_2", "a::443", "::1:443", "[::1]", "[::1]:443", "[::1%lo]:443", "[::1:443", "[name]:44", "[]:1", "[[::1]]:80", "[a]x:80", "[a]:1:80", "a]:1", "b[:80", "[::]:[1", "[a]:]", "a:b]", "空 格:90"} {
		check(t.Config{Dialer: t.NetDialer{}, TCPFallbackRelay: relay, TCPFallbackMode: t.TCPFallbackDisabled})
	}
}
