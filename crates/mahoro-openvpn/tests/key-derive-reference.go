package main

import (
	"fmt"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func main() {
	var source openvpn.KeySource2
	for i := range source.Client.PreMaster {
		source.Client.PreMaster[i] = byte(i + 1)
	}
	for i := range source.Client.Random1 {
		source.Client.Random1[i] = byte(i + 2)
		source.Client.Random2[i] = byte(i + 3)
		source.Server.Random1[i] = byte(i + 4)
		source.Server.Random2[i] = byte(i + 5)
	}
	client, server := openvpn.SessionID{'c', 'l', 'i', 'e', 'n', 't', '0', '1'}, openvpn.SessionID{'s', 'e', 'r', 'v', 'e', 'r', '0', '1'}
	for _, entry := range []struct {
		name string
		size int
		cID  openvpn.SessionID
		sID  openvpn.SessionID
	}{
		{"aes128", 16, client, server},
		{"aes192", 24, client, server},
		{"aes256", 32, client, server},
		{"second-session", 32, client, openvpn.SessionID{'s', 'e', 'r', 'v', 'e', 'r', '0', '2'}},
	} {
		keys, err := openvpn.DeriveClientKeyMaterial(source, entry.cID, entry.sID, entry.size)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%d\t%x\t%x\t%x\t%x\t%x\t%x\n",
			entry.name, entry.size, entry.cID, entry.sID,
			keys.SendCipherKey, keys.SendHMACKey, keys.RecvCipherKey, keys.RecvHMACKey)
	}
}
