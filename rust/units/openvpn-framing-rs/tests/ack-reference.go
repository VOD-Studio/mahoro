package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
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
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "receive":
			traceReceive()
			return
		case "transmit":
			traceTransmit()
			return
		case "replay":
			traceReplay()
			return
		}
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

func traceTransmit() {
	ctx := context.Background()
	local := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	remote := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
	var wire capture
	channel := openvpn.NewControlChannel(&wire, nil, local)
	channel.SetRemoteSessionID(remote)
	steps := []struct {
		action string
		queued []uint32
	}{
		{"retry", []uint32{42}},
		{"send", nil},
		{"send", []uint32{43}},
		{"retry", []uint32{71, 72, 73, 74, 75}},
		{"ack-0", nil},
		{"retry", nil},
		{"ack-1", nil},
		{"retry", []uint32{88}},
		{"epoch-reset", nil},
	}
	for _, step := range steps {
		for _, id := range step.queued {
			channel.QueueAck(id)
		}
		wire.writes = nil
		var err error
		switch step.action {
		case "retry":
			err = channel.RetransmitPending(ctx)
		case "send":
			_, err = channel.Send(ctx, openvpn.PControlV1, []byte{0xaa, byte(channel.PendingMessages())})
		case "ack-0", "ack-1":
			id := uint32(step.action[len(step.action)-1] - '0')
			ack := openvpn.ControlPacket{
				Opcode: openvpn.PAckV1, LocalSession: remote,
				AckRemoteSession: local, AckIDs: []uint32{id},
			}
			raw, err := ack.Encode(nil, 0, 0)
			if err != nil {
				panic(err)
			}
			wire.reads = append(wire.reads, raw)
			if _, err := channel.Read(ctx); err != io.EOF {
				panic(fmt.Sprintf("expected ACK followed by EOF: %v", err))
			}
		case "epoch-reset":
			channel.RotateKeyID()
			err = channel.SendSoftReset(ctx)
		}
		if err != nil {
			panic(err)
		}
		encoded := make([]string, 0, len(wire.writes))
		for _, raw := range wire.writes {
			encoded = append(encoded, fmt.Sprintf("%x", raw))
		}
		sort.Strings(encoded)
		result := "[]"
		if len(encoded) > 0 {
			result = strings.Join(encoded, ",")
		}
		fmt.Printf("%s\t%s\t%d\t%d\t%s\n",
			step.action, decimal(step.queued), channel.PendingMessages(), channel.PendingACKs(), result)
	}
}

func traceReplay() {
	ctx := context.Background()
	local := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	remote := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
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
	var wire capture
	channel := openvpn.NewControlChannel(&wire, client, local)
	channel.SetRemoteSessionID(remote)
	steps := []struct {
		name      string
		timestamp uint32
		packetID  uint32
		messageID uint32
	}{
		{"initial", 100, 1, 0},
		{"duplicate-datagram", 100, 1, 0},
		{"reliable-retransmission", 100, 2, 0},
		{"reordered-ahead", 100, 4, 2},
		{"reordered-earlier", 100, 3, 1},
		{"advance", 100, 7, 3},
		{"reordered-after-advance", 100, 5, 4},
		{"newer-timestamp", 101, 1, 5},
		{"late-previous-timestamp", 100, 6, 6},
		{"current-timestamp", 101, 2, 6},
	}
	for _, step := range steps {
		packet := openvpn.ControlPacket{
			Opcode: openvpn.PControlV1, LocalSession: remote,
			MessageID: step.messageID, Payload: []byte{byte(step.messageID), 0x5a},
		}
		raw, err := packet.Encode(server, step.packetID, step.timestamp)
		if err != nil {
			panic(err)
		}
		wire.reads = append(wire.reads, raw)
		for {
			if _, err := channel.Read(ctx); err == io.EOF {
				break
			} else if err != nil {
				panic(err)
			}
		}
		admitted := channel.PendingACKs() != 0
		if err := channel.SendAck(ctx); err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%d\t%d\t%t\n", step.name, step.packetID, step.timestamp, admitted)
	}
}
