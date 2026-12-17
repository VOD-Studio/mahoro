// Records the selected type, key, IV or salt, and errors of the embedded core.
package main

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/transport/shadowsocks/core"
)

func vector(method string, provided, password []byte) int {
	fmt.Printf("%x\t%x\t%x\t", method, provided, password)
	cipher, err := core.PickCipher(method, provided, string(password))
	if err != nil {
		fmt.Printf("error\t%s\n", err)
		return 0
	}
	switch cipher := cipher.(type) {
	case *core.AeadCipher:
		fmt.Printf("aead\t%x\t%d\n", cipher.Key, cipher.SaltSize())
		return len(cipher.Key)
	case *core.StreamCipher:
		fmt.Printf("stream\t%x\t%d\n", cipher.Key, cipher.IVSize())
		return len(cipher.Key)
	default:
		fmt.Println("plain")
		return 0
	}
}

func main() {
	var names []string
	for _, name := range core.ListCipher() {
		names = append(names, name, strings.ToLower(name))
	}
	names = append(names, "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
		"AES-128-CCM", "AES-192-CCM", "AES-256-CCM", "CHACHA8-IETF-POLY1305",
		"XCHACHA8-IETF-POLY1305", "CHACHA20-IETF-POLY1305", "XCHACHA20-IETF-POLY1305",
		"DUMMY", "dUmMy", "AEſ-128-CFB", "chacha20-ıetf", "aead-aes128-gcm",
		"none", "", " AES-128-CFB", "aes-128-gcm ", "2022-blake3-aes-128-gcm")
	password := []byte{0, 0xff, 0x89, 0x75, 0, 0xfa, 0x0a}
	for _, name := range names {
		length := vector(name, nil, password)
		if length != 0 {
			vector(name, bytes.Repeat([]byte{0x42}, length), password)
			vector(name, bytes.Repeat([]byte{0x89}, length-1), password)
			vector(name, bytes.Repeat([]byte{0x04}, length+1), password)
		} else {
			vector(name, []byte{0xff, 1}, nil)
		}
	}
}
