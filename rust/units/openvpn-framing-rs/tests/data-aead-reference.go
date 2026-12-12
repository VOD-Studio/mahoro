package main

import (
	"bytes"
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
	var clientID, serverID openvpn.SessionID
	copy(clientID[:], "client01")
	copy(serverID[:], "server01")
	for _, suite := range []struct {
		name string
		size int
	}{
		{openvpn.CipherAES128GCM, 16}, {openvpn.CipherAES192GCM, 24},
		{openvpn.CipherAES256GCM, 32}, {openvpn.CipherChaCha20Poly1305, 32},
	} {
		keys, err := openvpn.DeriveClientKeyMaterial(source, clientID, serverID, suite.size)
		if err != nil {
			panic(err)
		}
		reverse := &openvpn.KeyMaterial{
			SendCipherKey: keys.RecvCipherKey, SendHMACKey: keys.RecvHMACKey,
			RecvCipherKey: keys.SendCipherKey, RecvHMACKey: keys.SendHMACKey,
		}
		for _, peer := range []struct {
			id  uint32
			key uint8
		}{
			{openvpn.PeerIDUnset, 2}, {0x010203, 4},
		} {
			client, err := openvpn.NewDataChannel(keys, suite.name, "", peer.id, peer.key)
			if err != nil {
				panic(err)
			}
			server, err := openvpn.NewDataChannel(reverse, suite.name, "", peer.id, peer.key)
			if err != nil {
				panic(err)
			}
			fmt.Printf("profile\t%s\t%d\t%d\t%d\n", suite.name, suite.size, peer.id, peer.key)
			for _, endpoint := range []struct {
				role    string
				sender  *openvpn.DataChannel
				receive *openvpn.DataChannel
			}{
				{"client", client, server}, {"server", server, client},
			} {
				payloads := [][]byte{[]byte("first " + endpoint.role), bytes.Repeat([]byte{0x45, 0, 0xff}, 390),
					[]byte("third " + endpoint.role)}
				protected := make([][]byte, len(payloads))
				for i, payload := range payloads {
					wire, err := endpoint.sender.Encrypt(payload)
					if err != nil {
						panic(err)
					}
					protected[i] = wire
					fmt.Printf("%s\t%x\t%x\n", endpoint.role, payload, wire)
				}
				for _, i := range []int{2, 0, 1} {
					actual, err := endpoint.receive.Decrypt(protected[i])
					if err != nil || !bytes.Equal(actual, payloads[i]) {
						panic(fmt.Sprintf("%s packet %d: %v", endpoint.role, i+1, err))
					}
				}
				if _, err := endpoint.receive.Decrypt(protected[1]); err == nil {
					panic("duplicate UDP data packet was admitted")
				}
			}
		}
	}
}
