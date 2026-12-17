package main

import (
	"encoding/json"
	"os"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type fixture struct {
	Proto       string            `json:"proto"`
	Cipher      string            `json:"cipher"`
	Auth        string            `json:"auth"`
	CompLZO     string            `json:"comp_lzo"`
	DataCiphers []string          `json:"data_ciphers"`
	PeerInfo    map[string]string `json:"peer_info"`
	Options     string            `json:"options"`
	Metadata    string            `json:"metadata"`
}

func main() {
	fixtures := []fixture{
		{Proto: "udp", Cipher: "AES-128-GCM", Auth: "SHA256"},
		{Proto: "tcp", Cipher: "AES-256-CBC", Auth: "SHA1", CompLZO: "yes"},
		{Proto: "udp", Cipher: "AES-192-GCM", Auth: "SHA512"},
		{Proto: "tcp", Cipher: "AES-192-CBC", Auth: "SHA384", DataCiphers: []string{" chacha20-poly1305 ", "AES-CBC"}},
		{Proto: "udp", Cipher: "AES-128-CBC", Auth: "MD5", PeerInfo: map[string]string{
			"UV_DEVICE_ID": "fixture-µ", "IV_HWADDR": "52:54:00:ff:72:87", "IV_LZO": "0",
		}},
		{Proto: "tcp", Cipher: "AES-256-GCM", Auth: "SHA256", CompLZO: "yes", PeerInfo: map[string]string{
			"IV_CIPHERS": "AES-128-CBC", "IV_PROTO": "0", "IV_LZO": "0", "IV_VER": "test/1", "UV_EMPTY": "",
		}},
		{Proto: "udp", Cipher: "CHACHA20-POLY1305", Auth: "SHA384", PeerInfo: map[string]string{
			"IV_VER": "", "IV_PROTO": "0", "IV_LZO": "1", "UV_A": "a", "UV_Z": "z",
		}},
	}
	for i := range fixtures {
		f := &fixtures[i]
		f.Options = openvpn.InstallScriptOptionsString(f.Proto, f.Cipher, f.Auth, f.CompLZO)
		f.Metadata = openvpn.InstallScriptPeerInfo(f.Cipher, f.DataCiphers, f.CompLZO, f.PeerInfo)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(fixtures); err != nil {
		panic(err)
	}
}
