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
	client, err := openvpn.NewTLSCrypt(key, true)
	if err != nil {
		panic(err)
	}
	server, err := openvpn.NewTLSCrypt(key, false)
	if err != nil {
		panic(err)
	}
	clientID := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	serverID := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
	data := bytes.Repeat([]byte{0x00, 0x5a, 0x80, 0xff}, 68)
	cases := []struct {
		name     string
		send     *openvpn.TLSCrypt
		packetID uint32
		time     uint32
		packet   openvpn.ControlPacket
	}{
		{"client-reset", client, 1, 1700000000, openvpn.ControlPacket{
			Opcode: openvpn.PControlHardResetClientV2, LocalSession: clientID,
		}},
		{"server-reset", server, 1, 1700000000, openvpn.ControlPacket{
			Opcode: openvpn.PControlHardResetServerV2, LocalSession: serverID,
			AckIDs: []uint32{0}, AckRemoteSession: clientID,
		}},
		{"ack", client, 2, 1700000001, openvpn.ControlPacket{
			Opcode: openvpn.PAckV1, LocalSession: clientID,
			AckIDs: []uint32{0, 1, 2}, AckRemoteSession: serverID,
		}},
		{"server-record", server, 2, 1700000001, openvpn.ControlPacket{
			Opcode: openvpn.PControlV1, LocalSession: serverID, AckIDs: []uint32{0, 1},
			AckRemoteSession: clientID, MessageID: 1, Payload: data,
		}},
		{"client-record", client, 3, 1700000002, openvpn.ControlPacket{
			Opcode: openvpn.PControlV1, LocalSession: clientID, AckIDs: []uint32{1},
			AckRemoteSession: serverID, MessageID: 1, Payload: data[:31],
		}},
		{"soft-reset", server, 0xffffffff, 0xf0000000, openvpn.ControlPacket{
			Opcode: openvpn.PControlSoftResetV1, KeyID: 7, LocalSession: serverID,
		}},
	}
	for _, entry := range cases {
		wire, err := entry.packet.Encode(entry.send, entry.packetID, entry.time)
		if err != nil {
			panic(err)
		}
		plain, err := entry.packet.Encode(nil, 0, 0)
		if err != nil {
			panic(err)
		}
		role, recv := "client", server
		if entry.send == server {
			role, recv = "server", client
		}
		opened, id, stamp, err := openvpn.DecodeControlPacket(recv, wire)
		if err != nil || id != entry.packetID || stamp != entry.time {
			panic(fmt.Sprintf("%s packet metadata: %d %d %v", entry.name, id, stamp, err))
		}
		openedBytes, err := opened.Encode(nil, 0, 0)
		if err != nil || !bytes.Equal(plain, openedBytes) {
			panic(fmt.Sprintf("%s decoded packet: %v", entry.name, err))
		}
		fmt.Printf("%s\t%s\t%d\t%d\t%x\t%x\n", entry.name, role, id, stamp, plain, wire)
	}
}
