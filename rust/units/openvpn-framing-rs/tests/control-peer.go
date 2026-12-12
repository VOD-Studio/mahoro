package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type packetPipe struct {
	input   *bufio.Scanner
	wrapped []byte
}

func (p *packetPipe) ReadPacket(context.Context) ([]byte, error) {
	if !p.input.Scan() {
		if err := p.input.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	raw, err := hex.DecodeString(p.input.Text())
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 && openvpn.Opcode(raw[0]>>openvpn.OpcodeShift) == openvpn.PControlHardResetClientV3 {
		if len(p.wrapped) == 0 || !bytes.HasSuffix(raw, p.wrapped) {
			return nil, fmt.Errorf("expecting the fixture's client reset suffix")
		}
		raw = raw[:len(raw)-len(p.wrapped)]
	}
	return raw, nil
}

func (*packetPipe) WritePacket(_ context.Context, packet []byte) error {
	_, err := fmt.Printf("%x\n", packet)
	return err
}
func (p *packetPipe) WritePacketAllowActiveStop(ctx context.Context, packet []byte) error {
	return p.WritePacket(ctx, packet)
}
func (*packetPipe) Close() error         { return nil }
func (*packetPipe) LocalAddr() net.Addr  { return nil }
func (*packetPipe) RemoteAddr() net.Addr { return nil }

func main() {
	if len(os.Args) != 2 && (len(os.Args) != 3 || os.Args[2] != "rekey") {
		panic("expected key mode and optional rekey case")
	}
	deadline := time.AfterFunc(10*time.Second, func() {
		fmt.Fprintln(os.Stderr, "OpenVPN fixture timed out")
		os.Exit(1)
	})
	defer deadline.Stop()
	key := make([]byte, 256)
	for i := range key {
		key[i] = byte(i)
	}
	pipe := &packetPipe{input: bufio.NewScanner(os.Stdin)}
	var crypt openvpn.ControlCryptor
	var err error
	reset := openvpn.PControlHardResetClientV2
	switch os.Args[1] {
	case "plain":
	case "auth":
		crypt, err = openvpn.NewTLSAuth(key, "0", "SHA384")
	case "crypt":
		crypt, err = openvpn.NewTLSCrypt(key, false)
	case "crypt-v2":
		crypt, err = openvpn.NewTLSCrypt(key, false)
		pipe.wrapped = []byte("wrapped-client-key-fixture")
		reset = openvpn.PControlHardResetClientV3
	default:
		panic("unknown control key mode")
	}
	if err != nil {
		panic(err)
	}
	local := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
	remote := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	channel := openvpn.NewControlChannel(pipe, crypt, local)
	channel.SetRemoteSessionID(remote)
	ctx := context.Background()
	first, err := channel.Read(ctx)
	if err != nil || first.Opcode != reset || first.MessageID != 0 || first.LocalSession != remote {
		panic(fmt.Sprintf("client initial reset: %v", err))
	}
	if _, err := channel.Send(ctx, openvpn.PControlHardResetServerV2, nil); err != nil {
		panic(err)
	}
	if len(os.Args) == 3 {
		if err := exchangeRekeys(ctx, channel, pipe, crypt, local, remote); err != nil {
			panic(err)
		}
		return
	}
	for index, expected := range [][]byte{bytes.Repeat([]byte{0x3a}, 1100), []byte("client second")} {
		packet, err := channel.Read(ctx)
		if err != nil || packet.MessageID != uint32(index+1) || !bytes.Equal(packet.Payload, expected) {
			panic(fmt.Sprintf("ordered client control %d: %v", index+1, err))
		}
	}
	for _, payload := range [][]byte{bytes.Repeat([]byte{0xbe}, 32), []byte("server second")} {
		if _, err := channel.Send(ctx, openvpn.PControlV1, payload); err != nil {
			panic(err)
		}
	}
	if _, err := channel.Read(ctx); err != io.EOF || channel.PendingMessages() != 0 {
		panic(fmt.Sprintf("expected all outbound messages acknowledged and peer EOF: %v", err))
	}
}

func exchangeRekeys(ctx context.Context, channel *openvpn.ControlChannel, pipe *packetPipe, crypt openvpn.ControlCryptor, local, remote openvpn.SessionID) error {
	for epoch := uint8(1); epoch <= 2; epoch++ {
		if _, err := channel.Send(ctx, openvpn.PControlV1, []byte("retiring TLS data")); err != nil {
			return err
		}
		channel.AdoptKeyID(epoch)
		if err := channel.SendSoftReset(ctx); err != nil {
			return err
		}
		if err := channel.RetransmitPending(ctx); err != nil {
			return err
		}
		wire, err := pipe.ReadPacket(ctx)
		if err != nil {
			return err
		}
		reset, id, _, err := openvpn.DecodeControlPacket(crypt, wire)
		if err != nil {
			return err
		}
		if reset.Opcode != openvpn.PControlSoftResetV1 || reset.KeyID != epoch || reset.MessageID != 0 ||
			reset.LocalSession != remote || reset.AckRemoteSession != local || len(reset.AckIDs) != 1 || reset.AckIDs[0] != 0 {
			return fmt.Errorf("incorrect soft reset answer for epoch %d", epoch)
		}
		if crypt != nil && id != 3+4*uint32(epoch-1) {
			return fmt.Errorf("protected packet ID %d reset on epoch %d", id, epoch)
		}
		channel.MarkReceived(0)
		channel.QueueAck(0)
		first, err := channel.Read(ctx)
		if err != nil || first.MessageID != 1 || string(first.Payload) != "new client TLS data" {
			return fmt.Errorf("first client payload after rekey: %v", err)
		}
		for _, payload := range []string{"server TLS 1", "server TLS 2"} {
			if _, err := channel.Send(ctx, openvpn.PControlV1, []byte(payload)); err != nil {
				return err
			}
		}
		last, err := channel.Read(ctx)
		if err != nil || last.MessageID != 2 || string(last.Payload) != "new epoch confirmed" || channel.PendingMessages() != 0 {
			return fmt.Errorf("expected all rekey traffic acknowledged: %v", err)
		}
		if err := channel.SendAck(ctx); err != nil {
			return err
		}
	}
	return nil
}
