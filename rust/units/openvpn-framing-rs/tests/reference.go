package main

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type memoryConn struct {
	bytes.Buffer
}

func (*memoryConn) Close() error         { return nil }
func (*memoryConn) LocalAddr() net.Addr  { return nil }
func (*memoryConn) RemoteAddr() net.Addr { return nil }

func main() {
	client := openvpn.SessionID{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
	server := openvpn.SessionID{0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87}
	zero := openvpn.SessionID{}
	cases := []struct {
		name    string
		opcode  openvpn.Opcode
		key     uint8
		local   openvpn.SessionID
		remote  openvpn.SessionID
		acks    []uint32
		message uint32
		payload []byte
	}{
		{"client-v1", openvpn.PControlHardResetClientV1, 0, client, zero, nil, 0, nil},
		{"server-v1", openvpn.PControlHardResetServerV1, 0, server, client, []uint32{0}, 0, nil},
		{"client-v2", openvpn.PControlHardResetClientV2, 0, client, zero, nil, 0, nil},
		{"server-v2", openvpn.PControlHardResetServerV2, 0, server, client, []uint32{0}, 0, nil},
		{"ack", openvpn.PAckV1, 0, client, server, []uint32{3, 0x1020304}, 0, nil},
		{"tls-record", openvpn.PControlV1, 0, client, server, []uint32{0, 1}, 2, []byte{22, 3, 3, 0, 4, 20, 0, 0, 0}},
		{"soft-reset", openvpn.PControlSoftResetV1, 5, server, zero, nil, 0, nil},
		{"client-v3", openvpn.PControlHardResetClientV3, 0, client, zero, nil, 0, []byte{0, 0, 0, 1}},
		{"wrapped-client-key", openvpn.PControlWKCV1, 1, client, server, []uint32{2}, 3, []byte{0, 0x80, 0xff, 1}},
		{"full-ack-window", openvpn.PAckV1, 7, server, client, []uint32{7, 6, 5, 4, 3, 2, 1, 0}, 0, nil},
	}
	for _, entry := range cases {
		packet := openvpn.ControlPacket{
			Opcode:           entry.opcode,
			KeyID:            entry.key,
			LocalSession:     entry.local,
			AckIDs:           entry.acks,
			AckRemoteSession: entry.remote,
			MessageID:        entry.message,
			Payload:          entry.payload,
		}
		wire, err := packet.Encode(nil, 0, 0)
		if err != nil {
			panic(err)
		}
		decoded, _, _, err := openvpn.DecodeControlPacket(nil, wire)
		if err != nil {
			panic(err)
		}
		var conn memoryConn
		tcp := openvpn.NewTCPPacketIO(&conn)
		if err := tcp.WritePacket(wire); err != nil {
			panic(err)
		}
		framed := bytes.Clone(conn.Bytes())
		read, err := tcp.ReadPacket()
		if err != nil || !bytes.Equal(read, wire) || conn.Len() != 0 {
			panic(fmt.Sprintf("reading framed packet %s: %v", entry.name, err))
		}
		ackIDs := make([]string, 0, len(decoded.AckIDs))
		for _, id := range decoded.AckIDs {
			ackIDs = append(ackIDs, strconv.FormatUint(uint64(id), 10))
		}
		fmt.Printf("%s\t%d\t%d\t%x\t%s\t%x\t%d\t%x\t%x\t%x\n",
			entry.name, decoded.Opcode, decoded.KeyID, decoded.LocalSession, strings.Join(ackIDs, ","),
			decoded.AckRemoteSession, decoded.MessageID, decoded.Payload, wire, framed)
	}
}
