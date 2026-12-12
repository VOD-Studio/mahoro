package main

import (
	"bytes"
	"fmt"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func main() {
	key := make([]byte, 256)
	for i := range key {
		key[i] = byte(i)
	}
	clientID := openvpn.SessionID{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37}
	serverID := openvpn.SessionID{0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47}
	for _, digest := range []string{"MD5", "SHA-1", "", "SHA384", "SHA512"} {
		for _, entry := range []struct {
			send    string
			receive string
			message openvpn.ControlPacket
		}{
			{"1", "0", openvpn.ControlPacket{Opcode: openvpn.PControlHardResetClientV2,
				LocalSession: clientID}},
			{"0", "1", openvpn.ControlPacket{Opcode: openvpn.PControlV1, KeyID: 2,
				LocalSession: serverID, AckRemoteSession: clientID,
				AckIDs: []uint32{0, 1}, MessageID: 3, Payload: []byte{0x16, 3, 3, 0, 1, 0xff}}},
			{"", "", openvpn.ControlPacket{Opcode: openvpn.PAckV1,
				LocalSession: clientID, AckRemoteSession: serverID, AckIDs: []uint32{4}}},
		} {
			send, err := openvpn.NewTLSAuth(key, entry.send, digest)
			if err != nil {
				panic(err)
			}
			receive, err := openvpn.NewTLSAuth(key, entry.receive, digest)
			if err != nil {
				panic(err)
			}
			const packetID, unixTime = 0xf0123456, 0x66abcdef
			protected, err := entry.message.Encode(send, packetID, unixTime)
			if err != nil {
				panic(err)
			}
			plain, err := entry.message.Encode(nil, 0, 0)
			if err != nil {
				panic(err)
			}
			opened, id, stamp, err := openvpn.DecodeControlPacket(receive, protected)
			if err != nil || id != packetID || stamp != unixTime {
				panic(fmt.Sprintf("tls-auth %s/%s: id=%d timestamp=%d error=%v", digest, entry.send, id, stamp, err))
			}
			openedBytes, err := opened.Encode(nil, 0, 0)
			if err != nil || !bytes.Equal(plain, openedBytes) {
				panic(fmt.Sprintf("tls-auth %s/%s decoded bytes: %v", digest, entry.send, err))
			}
			fmt.Printf("%s\t%s\t%s\t%d\t%d\t%d\t%x\t%x\n",
				digest, entry.send, entry.receive, send.TagSize(), id, stamp, plain, protected)
		}
	}
}
