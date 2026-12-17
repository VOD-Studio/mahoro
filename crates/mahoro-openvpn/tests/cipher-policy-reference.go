package main

import (
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func text(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func main() {
	a128 := openvpn.CipherAES128GCM
	a256 := openvpn.CipherAES256GCM
	cbc := openvpn.CipherAES128CBC
	cha := openvpn.CipherChaCha20Poly1305
	for _, entry := range []struct {
		name      string
		primary   string
		preferred []string
		fallback  string
		pushed    []string
		legacy    string
	}{
		{"no-push", a256, []string{cha, a128}, cbc, nil, ""},
		{"server-order", a256, []string{a256, a128}, "", []string{cbc, a128, a256}, ""},
		{"legacy-with-list", a128, []string{cha, a256}, "", nil, a256},
		{"list-over-legacy", a128, []string{cha, a256}, "", []string{cha}, a256},
		{"aliases", a128, []string{"aes-cbc"}, "", []string{"aes-128-cbc"}, ""},
		{"fallback", a128, []string{cha}, "aes-cbc", []string{a256}, ""},
		{"no-common-cipher", a128, []string{cha}, "", []string{a256}, ""},
		{"legacy-same-with-fallback", a128, nil, cbc, nil, a128},
		{"legacy-different", a128, nil, "", nil, a256},
		{"legacy-different-with-fallback", a128, nil, cbc, nil, a256},
		{"unsupported-legacy", a128, nil, "", nil, "unlisted"},
		{"unknown-list", a128, nil, cbc, []string{"unlisted"}, ""},
		{"server-list-no-local-preference", a128, nil, "", []string{"unlisted", a256, cha}, ""},
	} {
		config := openvpn.ClientConfig{
			Cipher: entry.primary, DataCiphers: entry.preferred, FallbackCipher: entry.fallback,
		}
		negotiated, err := config.NegotiateCipher(entry.pushed, entry.legacy)
		if err != nil {
			negotiated = "none"
		}
		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			entry.name, entry.primary, text(strings.Join(entry.preferred, ":")), text(entry.fallback),
			text(strings.Join(entry.pushed, ":")), text(entry.legacy), negotiated)
	}
}
