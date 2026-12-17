package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/kcptun"
)

type memoryConn struct{ bytes.Buffer }

func (m *memoryConn) Close() error                     { return nil }
func (m *memoryConn) LocalAddr() net.Addr              { return nil }
func (m *memoryConn) RemoteAddr() net.Addr             { return nil }
func (m *memoryConn) SetDeadline(time.Time) error      { return nil }
func (m *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memoryConn) SetWriteDeadline(time.Time) error { return nil }

type region struct {
	Length  int    `json:"length"`
	Pattern string `json:"pattern,omitempty"`
	Seed    uint32 `json:"seed,omitempty"`
}

func (r region) appendTo(output []byte) []byte {
	state := r.Seed
	for index := 0; index < r.Length; index++ {
		if r.Seed == 0 {
			output = append(output, r.Pattern[index%len(r.Pattern)])
			continue
		}
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		output = append(output, byte(state))
	}
	return output
}

type write struct {
	Regions []region `json:"regions"`
	Wire    []byte   `json:"wire"`
}

type profile struct {
	Name   string  `json:"name"`
	Writes []write `json:"writes"`
}

func repeat(pattern string, length int) []region {
	return []region{{Length: length, Pattern: pattern}}
}

func noise(seed uint32, length int) []region {
	return []region{{Length: length, Seed: seed}}
}

func mixed(seed uint32, prefixLength int, pattern string, bodyLength int) []region {
	return []region{{Length: prefixLength, Seed: seed}, {Length: bodyLength, Pattern: pattern}}
}

func record(name string, writes ...[]region) profile {
	carrier := new(memoryConn)
	stream := kcptun.NewCompStream(carrier)
	result := profile{Name: name, Writes: make([]write, 0, len(writes))}
	var expected []byte
	for _, regions := range writes {
		payload := make([]byte, 0)
		for _, r := range regions {
			payload = r.appendTo(payload)
		}
		expected = append(expected, payload...)
		before := carrier.Len()
		size, err := stream.Write(payload)
		if err != nil || size != len(payload) {
			panic("Go Kcptun stream write failed")
		}
		wire := append([]byte{}, carrier.Bytes()[before:]...)
		result.Writes = append(result.Writes, write{regions, wire})
	}
	decoded, err := io.ReadAll(kcptun.NewCompStream(carrier))
	if err != nil || !bytes.Equal(decoded, expected) {
		panic("Go Kcptun stream readback failed")
	}
	return result
}

func decode() {
	wire, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	carrier := &memoryConn{*bytes.NewBuffer(wire)}
	if _, err := io.Copy(os.Stdout, kcptun.NewCompStream(carrier)); err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "decode" {
		decode()
		return
	}
	profiles := []profile{
		record("no-writes"),
		record("empty-and-short-writes", repeat("", 0), repeat("one", 3), repeat("", 0), noise(31, 11)),
		record("minimum-compression-length", repeat("A", 16), repeat("A", 17), repeat("A", 18), noise(92, 31)),
		record("uncompressed-binary", noise(1689, 512), noise(8093, 1024)),
		record("several-compressible-writes", repeat("SMUX stream data\n", 4089), repeat("chunk boundary ", 1190)),
		record("compression-cutoff", mixed(22, 111, "a", 30), mixed(22, 111, "a", 31), mixed(22, 111, "a", 32)),
		record("extended-literals", mixed(22, 58, "ab", 137), mixed(22, 62, "ab", 137),
			mixed(22, 254, "ab", 707), mixed(22, 258, "ab", 707)),
		record("copy-length-boundaries", repeat("B", 65), repeat("B", 66), repeat("B", 67),
			repeat("B", 68), repeat("B", 69), repeat("B", 129), repeat("B", 133)),
		record("64-kib-boundaries", repeat("mixed Block payload 0 ", 65535),
			repeat("mixed Block payload 1 ", 65536), repeat("mixed Block payload 2 ", 65537)),
		record("three-chunks-one-write", repeat("four bytes!", 131089)),
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(profiles); err != nil {
		panic(err)
	}
}
