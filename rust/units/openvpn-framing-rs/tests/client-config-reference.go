package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func main() {
	fixturePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	static := []byte(hex.EncodeToString(bytes.Repeat([]byte{2}, 256)))
	wrapped := pem.EncodeToMemory(&pem.Block{
		Type: "OpenVPN tls-crypt-v2 client key", Bytes: append(bytes.Repeat([]byte{3}, 256), []byte("wrapped-fixture")...),
	})
	cases := []struct {
		name  string
		apply func(*openvpn.ClientConfig)
	}{
		{"defaults", func(*openvpn.ClientConfig) {}},
		{"tcp-cbc", func(c *openvpn.ClientConfig) {
			c.Proto, c.Dev, c.Cipher, c.Auth, c.CompLZO = " Tcp4-Client ", " TUN ", " aes-cbc ", "sha-1", " adaptive "
			c.PingInterval, c.PingRestart = 7*time.Second, 31*time.Second
		}},
		{"ipv6-host", func(c *openvpn.ClientConfig) {
			c.Proto, c.RemoteHost, c.Cipher = "UDP4", " ::1 ", openvpn.CipherChaCha20Poly1305
		}},
		{"client-cert", func(c *openvpn.ClientConfig) {
			c.Cert, c.Key, c.Username, c.TransitionWindowSet = fixturePEM, fixturePEM, "", true
		}},
		{"tls-auth", func(c *openvpn.ClientConfig) {
			c.TLSAuth, c.KeyDirection, c.Auth = static, "1", "sha384"
			c.TransitionWindow, c.TransitionWindowSet = 2*time.Minute, true
		}},
		{"tls-crypt", func(c *openvpn.ClientConfig) { c.TLSCrypt = static }},
		{"tls-crypt-v2", func(c *openvpn.ClientConfig) { c.TLSCryptV2 = wrapped }},
		{"missing-port", func(c *openvpn.ClientConfig) { c.RemotePort = 0 }},
		{"tap", func(c *openvpn.ClientConfig) { c.Dev = "TAP" }},
		{"bad-proto", func(c *openvpn.ClientConfig) { c.Proto = "udp6" }},
		{"bad-cipher", func(c *openvpn.ClientConfig) { c.Cipher = "missing" }},
		{"bad-auth", func(c *openvpn.ClientConfig) { c.Auth = "missing" }},
		{"key-direction", func(c *openvpn.ClientConfig) { c.KeyDirection = " 1 " }},
		{"legacy-conflict", func(c *openvpn.ClientConfig) { c.TLSAuth, c.TLSCrypt = static, static }},
		{"v2-conflict", func(c *openvpn.ClientConfig) { c.TLSCrypt, c.TLSCryptV2 = static, wrapped }},
		{"missing-ca", func(c *openvpn.ClientConfig) { c.CA = nil }},
		{"invalid-ca", func(c *openvpn.ClientConfig) { c.CA = []byte("invalid") }},
		{"partial-identity", func(c *openvpn.ClientConfig) { c.Cert = fixturePEM }},
		{"missing-credentials", func(c *openvpn.ClientConfig) { c.Username = "  " }},
		{"negative-ping", func(c *openvpn.ClientConfig) { c.PingInterval = -time.Second }},
		{"negative-restart", func(c *openvpn.ClientConfig) { c.PingRestart = -time.Second }},
		{"negative-transition", func(c *openvpn.ClientConfig) { c.TransitionWindow = -time.Second }},
		{"bad-static", func(c *openvpn.ClientConfig) { c.TLSAuth = []byte("00") }},
	}
	results := make([]map[string]any, 0, len(cases))
	for _, test := range cases {
		c := openvpn.ClientConfig{RemoteHost: " host.test ", RemotePort: 443, CA: fixturePEM, Username: "fixture"}
		test.apply(&c)
		result := map[string]any{"case": test.name}
		if err := c.Prepare(); err != nil {
			result["error"] = err.Error()
		} else {
			protection := "plain"
			switch {
			case len(c.TLSAuthKey) > 0:
				protection = "tls-auth"
			case len(c.TLSCryptKey) > 0:
				protection = "tls-crypt"
			case len(c.TLSCryptV2Key) > 0 && len(c.TLSCryptV2WrappedKey) > 0:
				protection = "tls-crypt-v2"
			}
			result["host"], result["port"] = c.RemoteHost, c.RemotePort
			result["proto"], result["cipher"], result["auth"] = c.Proto, c.Cipher, c.Auth
			result["comp-lzo"], result["identity"] = c.CompLZO == openvpn.CompLzoYes, len(c.Cert) > 0 && len(c.Key) > 0
			result["protection"] = protection
			result["ping"], result["restart"] = c.PingInterval/time.Second, c.PingRestart/time.Second
			if c.TransitionWindowSet {
				result["transition"] = c.TransitionWindow / time.Second
			}
		}
		results = append(results, result)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		panic(err)
	}
}
