package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/openvpn"
)

const serverName = "openvpn.fixture.test"

type clientResetIO struct {
	openvpn.PacketIO
	wrapped []byte
}

func (p *clientResetIO) ReadPacket() ([]byte, error) {
	raw, err := p.PacketIO.ReadPacket()
	if len(raw) == 0 || openvpn.Opcode(raw[0]>>openvpn.OpcodeShift) != openvpn.PControlHardResetClientV3 {
		return raw, err
	}
	if len(p.wrapped) == 0 || !bytes.HasSuffix(raw, p.wrapped) {
		return nil, fmt.Errorf("incorrect fixture client reset suffix")
	}
	return raw[:len(raw)-len(p.wrapped)], err
}

func certificates() (tls.Certificate, []byte, error) {
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	root := x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OpenVPN fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	endpoint := x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: serverName},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, DNSNames: []string{serverName},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, &root, &root, &ca.PublicKey, ca)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &endpoint, &root, &leaf.PublicKey, ca)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leaf}, rootDER, nil
}

func main() {
	if len(os.Args) != 3 {
		panic("expected key mode and TLS version")
	}
	deadline := time.AfterFunc(15*time.Second, func() {
		fmt.Fprintln(os.Stderr, "OpenVPN TCP TLS fixture timed out")
		os.Exit(1)
	})
	defer deadline.Stop()
	name, tlsVersion := os.Args[1], tls.VersionTLS13
	if os.Args[2] == "12" {
		tlsVersion = tls.VersionTLS12
	}
	certificate, root, err := certificates()
	if err != nil {
		panic(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()
	fmt.Printf("%s\t%x\n", ln.Addr(), root)
	conn, err := ln.Accept()
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	packets := &clientResetIO{PacketIO: openvpn.NewTCPPacketIO(conn)}
	key := make([]byte, 256)
	for i := range key {
		key[i] = byte(i)
	}
	var crypt openvpn.ControlCryptor
	switch name {
	case "plain":
	case "auth":
		crypt, err = openvpn.NewTLSAuth(key, "0", "SHA384")
	case "crypt":
		crypt, err = openvpn.NewTLSCrypt(key, false)
	case "crypt-v2":
		crypt, err = openvpn.NewTLSCrypt(key, false)
		packets.wrapped = []byte("wrapped-client-key-fixture")
	default:
		panic("unknown control key mode")
	}
	if err != nil {
		panic(err)
	}
	mux := openvpn.NewPacketMux(packets)
	go mux.Run()
	defer mux.Close()
	server := openvpn.SessionID{8, 7, 6, 5, 4, 3, 2, 1}
	client := openvpn.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	channel := openvpn.NewControlChannel(mux, crypt, server)
	channel.SetRemoteSessionID(client)
	ctx := context.Background()
	packet, err := channel.Read(ctx)
	if err != nil || packet.MessageID != 0 || packet.LocalSession != client {
		panic(fmt.Sprintf("client reset: %v", err))
	}
	if _, err := channel.Send(ctx, openvpn.PControlHardResetServerV2, nil); err != nil {
		panic(err)
	}
	stream := tls.Server(openvpn.NewControlConn(channel), &tls.Config{
		Certificates: []tls.Certificate{certificate}, MinVersion: uint16(tlsVersion), MaxVersion: uint16(tlsVersion),
	})
	if err := stream.Handshake(); err != nil {
		panic(err)
	}
	request := bytes.Repeat([]byte{0x12, 0x34, 0x56}, 4096)
	input := make([]byte, len(request))
	if _, err := io.ReadFull(stream, input); err != nil || !bytes.Equal(request, input) {
		panic(fmt.Sprintf("read client payload: %v", err))
	}
	if _, err := stream.Write(bytes.Repeat([]byte{0x78, 0x9a, 0xbc}, 4096)); err != nil {
		panic(err)
	}
	final := make([]byte, 1)
	if _, err := io.ReadFull(stream, final); err != nil || final[0] != 0x7f {
		panic(fmt.Sprintf("read final client byte: %v", err))
	}
}
