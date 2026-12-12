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
	if len(os.Args) != 2 {
		panic("expected key mode")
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
