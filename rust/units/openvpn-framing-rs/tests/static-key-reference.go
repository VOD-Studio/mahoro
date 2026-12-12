package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func main() {
	key := make([]byte, 256)
	for i := range key {
		key[i] = byte(i)
	}
	raw := hex.EncodeToString(key)
	block := "  # fixture\r\n-----BEGIN OpenVPN Static key V1-----\r\n\r\n"
	for start := 0; start < len(raw); start += 32 {
		block += "  " + strings.ToUpper(raw[start:start+32]) + "  \r\n"
	}
	block += "-----END OpenVPN Static key V1-----\r\n"
	for _, entry := range []struct {
		name string
		key  string
	}{
		{"raw", raw},
		{"block", block},
		{"split-nibble", raw[:33] + "\n   # between lines\n" + raw[33:]},
		{"block-suffix", strings.ReplaceAll(block, "Static key V1", "Static key V1 fixture")},
	} {
		decoded, err := openvpn.DecodeStaticKey([]byte(entry.key))
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%x\n", entry.name, sha256.Sum256(decoded))
	}
}
