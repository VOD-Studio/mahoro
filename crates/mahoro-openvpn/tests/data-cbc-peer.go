package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"

	"github.com/metacubex/mihomo/transport/openvpn"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	cipherName, authName := os.Args[1], os.Args[2]
	keySize, err := strconv.Atoi(os.Args[3])
	if err != nil {
		return err
	}
	peerID, err := strconv.ParseUint(os.Args[4], 10, 24)
	if err != nil {
		return err
	}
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
	keys, err := openvpn.DeriveClientKeyMaterial(source, clientID, serverID, keySize)
	if err != nil {
		return err
	}
	server, err := openvpn.NewDataChannel(&openvpn.KeyMaterial{
		SendCipherKey: keys.RecvCipherKey, SendHMACKey: keys.RecvHMACKey,
		RecvCipherKey: keys.SendCipherKey, RecvHMACKey: keys.SendHMACKey,
	}, cipherName, authName, uint32(peerID), 3)
	if err != nil {
		return err
	}
	input := bufio.NewScanner(os.Stdin)
	for _, size := range []int{1170, 0, 12, 12} {
		if !input.Scan() {
			return fmt.Errorf("missing Rust packet of size %d", size)
		}
		wire, err := hex.DecodeString(input.Text())
		if err != nil {
			return err
		}
		payload, err := server.Decrypt(wire)
		if err != nil || !bytes.Equal(payload, bytes.Repeat([]byte{0x45}, size)) {
			return fmt.Errorf("decode Rust packet of size %d: %v", size, err)
		}
	}
	if !input.Scan() {
		return fmt.Errorf("missing duplicate Rust packet")
	}
	wire, err := hex.DecodeString(input.Text())
	if err != nil {
		return err
	}
	if _, err = server.Decrypt(wire); err == nil {
		return fmt.Errorf("duplicate Rust packet accepted")
	}
	packets := make([][]byte, 0, 4)
	for _, size := range []int{0, 12, 1170, 12} {
		wire, err := server.Encrypt(bytes.Repeat([]byte{0x60}, size))
		if err != nil {
			return err
		}
		packets = append(packets, wire)
	}
	for _, index := range []int{2, 0, 1, 3, 1} {
		fmt.Printf("%x\n", packets[index])
	}
	return nil
}
