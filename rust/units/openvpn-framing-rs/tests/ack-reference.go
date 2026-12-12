package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type capture struct {
	reads  [][]byte
	writes [][]byte
}

func (c *capture) ReadPacket(context.Context) ([]byte, error) {
	if len(c.reads) == 0 {
		return nil, io.EOF
	}
	packet := c.reads[0]
	c.reads = c.reads[1:]
	return packet, nil
}
func (*capture) Close() error         { return nil }
func (*capture) LocalAddr() net.Addr  { return nil }
func (*capture) RemoteAddr() net.Addr { return nil }
func (c *capture) WritePacket(_ context.Context, packet []byte) error {
	c.writes = append(c.writes, bytes.Clone(packet))
	return nil
}
func (c *capture) WritePacketAllowActiveStop(ctx context.Context, packet []byte) error {
	return c.WritePacket(ctx, packet)
}

func decimal(ids []uint32) string {
	if len(ids) == 0 {
		return "[]"
	}
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		values = append(values, strconv.FormatUint(uint64(id), 10))
	}
	return strings.Join(values, ",")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "receive" {
		traceReceive()
		return
	}
	key := make([]byte, 256)
	for i := range key {
		key[i] = byte(i)
	}
	var plain openvpn.ControlCryptor
	client, err := openvpn.NewTLSCrypt(key, true)
	if err != nil {
		panic(err)
	}
	server, err := openvpn.NewTLSCrypt(key, false)
	if err != nil {
		panic(err)
	}
	steps := []struct {
		action string
		queued []uint32
	}{
		{"ack", nil},
		{"control", []uint32{0, 1, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}},
		{"ack", nil},
		{"ack", nil},
		{"ack", nil},
		{"ack", nil},
		{"control", nil},
		{"control", []uint32{11, 13, 11, 12}},
		{"control", nil},
		{"reset", []uint32{7, 8}},
		{"ack", nil},
		{"control", nil},
	}
	for _, mode := range []struct {
		name    string
		send    openvpn.ControlCryptor
		receive openvpn.ControlCryptor
	}{
		{"plain", plain, plain},
		{"protected", client, server},
	} {
		var output capture
		local := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
		remote := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
		channel := openvpn.NewControlChannel(&output, mode.send, local)
		channel.SetRemoteSessionID(remote)
		for _, step := range steps {
			for _, id := range step.queued {
				channel.QueueAck(id)
			}
			output.writes = nil
			switch step.action {
			case "reset":
				channel.RotateKeyID()
			case "ack":
				if err := channel.SendAck(context.Background()); err != nil {
					panic(err)
				}
			case "control":
				if _, err := channel.Send(context.Background(), openvpn.PControlV1, nil); err != nil {
					panic(err)
				}
			}
			result := "-"
			if len(output.writes) == 1 {
				packet, _, _, err := openvpn.DecodeControlPacket(mode.receive, output.writes[0])
				if err != nil {
					panic(err)
				}
				if len(packet.AckIDs) != 0 && packet.AckRemoteSession != remote {
					panic("unexpected ACK remote session")
				}
				result = decimal(packet.AckIDs)
			} else if len(output.writes) != 0 {
				panic("more than one output packet for one operation")
			}
			fmt.Printf("%s\t%s\t%s\t%d\t%s\n",
				mode.name, step.action, decimal(step.queued), channel.PendingACKs(), result)
		}
	}
}

func traceReceive() {
	ctx := context.Background()
	local := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	remote := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
	var wire capture
	channel := openvpn.NewControlChannel(&wire, nil, local)
	channel.SetRemoteSessionID(remote)
	steps := []struct {
		name     string
		messages []uint32
	}{
		{"hold-gap", []uint32{2, 3}},
		{"buffered-retry", []uint32{2, 0}},
		{"bridge-first-gap", []uint32{1, 5}},
		{"close-second-gap", []uint32{4}},
		{"already-delivered-retry", []uint32{3, 6, 7}},
		{"advance", []uint32{8, 9, 10}},
		{"new-epoch", []uint32{1, 0}},
	}
	for _, step := range steps {
		if step.name == "new-epoch" {
			channel.RotateKeyID()
		}
		for _, id := range step.messages {
			packet := openvpn.ControlPacket{
				Opcode: openvpn.PControlV1, KeyID: channel.KeyID(), LocalSession: remote,
				MessageID: id, Payload: []byte{byte(id), 0x5a},
			}
			raw, err := packet.Encode(nil, 0, 0)
			if err != nil {
				panic(err)
			}
			wire.reads = append(wire.reads, raw)
		}
		var delivered []uint32
		for {
			packet, err := channel.Read(ctx)
			if err == io.EOF {
				break
			}
			if err != nil {
				panic(err)
			}
			if !bytes.Equal(packet.Payload, []byte{byte(packet.MessageID), 0x5a}) {
				panic("control message lost its original payload")
			}
			delivered = append(delivered, packet.MessageID)
		}
		wire.writes = nil
		if err := channel.SendAck(ctx); err != nil {
			panic(err)
		}
		var acks []uint32
		for _, raw := range wire.writes {
			packet, _, _, err := openvpn.DecodeControlPacket(nil, raw)
			if err != nil {
				panic(err)
			}
			acks = append(acks, packet.AckIDs...)
		}
		fmt.Printf("%s\t%s\t%s\t%s\n", step.name, decimal(step.messages), decimal(delivered), decimal(acks))
	}
}
