package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type capture struct {
	writes [][]byte
}

func (*capture) ReadPacket(context.Context) ([]byte, error) { return nil, io.EOF }
func (*capture) Close() error                               { return nil }
func (*capture) LocalAddr() net.Addr                        { return nil }
func (*capture) RemoteAddr() net.Addr                       { return nil }
func (c *capture) WritePacket(_ context.Context, packet []byte) error {
	c.writes = append(c.writes, bytes.Clone(packet))
	return nil
}
func (c *capture) WritePacketAllowActiveStop(ctx context.Context, packet []byte) error {
	return c.WritePacket(ctx, packet)
}

func main() {
	staticKey := make([]byte, 256)
	for i := range staticKey {
		staticKey[i] = byte(i)
	}
	suffix := []byte("wrapped-client-key-fixture")
	body := append(bytes.Clone(staticKey), suffix...)
	input := pem.EncodeToMemory(&pem.Block{Type: "OpenVPN tls-crypt-v2 client key", Bytes: body})
	key, wrapped, err := openvpn.DecodeTLSCryptV2ClientKey(input)
	if err != nil || !bytes.Equal(key, staticKey) || !bytes.Equal(wrapped, suffix) {
		panic(fmt.Sprintf("static key and wrapped suffix: %v", err))
	}
	client, err := openvpn.NewTLSCryptV2(key, wrapped)
	if err != nil {
		panic(err)
	}
	server, err := openvpn.NewTLSCrypt(key, false)
	if err != nil {
		panic(err)
	}
	local := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	ctx := context.Background()
	var output capture
	channel := openvpn.NewControlChannel(&output, client, local)
	if err := channel.SendReset(ctx); err != nil {
		panic(err)
	}
	if err := channel.RetransmitPending(ctx); err != nil {
		panic(err)
	}
	if _, err := channel.Send(ctx, openvpn.PControlV1, []byte{22, 3, 3, 0, 1, 0xff}); err != nil {
		panic(err)
	}
	if len(output.writes) != 3 {
		panic("expected reset, retransmission, and normal reliable control")
	}
	const fixtureTime = 1700000000
	for index, name := range []string{"reset", "retry", "control"} {
		wire := output.writes[index]
		expectedMessage, opcode := uint32(0), openvpn.PControlHardResetClientV3
		if index < 2 {
			if !bytes.HasSuffix(wire, suffix) {
				panic("missing wrapped key on initial reset")
			}
			wire = wire[:len(wire)-len(suffix)]
		} else {
			expectedMessage, opcode = 1, openvpn.PControlV1
		}
		packet, packetID, _, err := openvpn.DecodeControlPacket(server, wire)
		if err != nil || packetID != uint32(index+1) || packet.MessageID != expectedMessage || packet.Opcode != opcode {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		plain, err := packet.Encode(nil, 0, 0)
		if err != nil {
			panic(err)
		}
		fixedWire, err := packet.Encode(client, packetID, fixtureTime)
		if err != nil {
			panic(err)
		}
		if index < 2 {
			fixedWire = append(fixedWire, wrapped...)
		}
		fmt.Printf("%s\t%d\t%d\t%x\t%x\n", name, packetID, fixtureTime, plain, fixedWire)
	}
	serverReset := openvpn.ControlPacket{Opcode: openvpn.PControlHardResetServerV2,
		LocalSession: openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}, AckRemoteSession: local, AckIDs: []uint32{0}}
	plain, err := serverReset.Encode(nil, 0, 0)
	if err != nil {
		panic(err)
	}
	wire, err := serverReset.Encode(server, 1, fixtureTime)
	if err != nil {
		panic(err)
	}
	fmt.Printf("reply\t1\t%d\t%x\t%x\n", fixtureTime, plain, wire)
}
