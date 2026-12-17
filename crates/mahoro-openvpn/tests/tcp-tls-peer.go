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
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/openvpn"
	"github.com/rasky/go-lzo"
)

const serverName = "openvpn.fixture.test"

type clientResetIO struct {
	openvpn.PacketIO
	wrapped []byte
}

type loopbackUDP struct {
	socket         *net.UDPConn
	peer           *net.UDPAddr
	droppedControl bool
	dropRekey      bool
	writeMu        sync.Mutex
	reorderReset   bool
	delayedControl []byte
}

func (p *loopbackUDP) ReadPacket() ([]byte, error) {
	raw := make([]byte, 65_536)
	for {
		count, address, err := p.socket.ReadFromUDP(raw)
		if err != nil {
			return nil, err
		}
		if count == 0 || address.AddrPort() != p.peer.AddrPort() {
			continue
		}
		opcode := openvpn.Opcode(raw[0] >> openvpn.OpcodeShift)
		if opcode == openvpn.PControlV1 && !p.droppedControl {
			p.droppedControl = true
			continue
		}
		if opcode == openvpn.PControlSoftResetV1 && p.dropRekey {
			p.dropRekey = false
			continue
		}
		return raw[:count], nil
	}
}

func (p *loopbackUDP) WritePacket(raw []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.reorderReset {
		switch openvpn.Opcode(raw[0] >> openvpn.OpcodeShift) {
		case openvpn.PControlV1:
			if p.delayedControl == nil {
				p.delayedControl = bytes.Clone(raw)
				return nil
			}
		case openvpn.PControlSoftResetV1:
			if p.delayedControl == nil {
				return fmt.Errorf("reset before the last TLS control packet was written")
			}
			p.reorderReset = false
			if err := p.send(raw); err != nil {
				return err
			}
			raw, p.delayedControl = p.delayedControl, nil
		}
	}
	return p.send(raw)
}

func (p *loopbackUDP) send(raw []byte) error {
	count, err := p.socket.WriteToUDP(raw, p.peer)
	if err == nil && count != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

func (p *loopbackUDP) Close() error         { return p.socket.Close() }
func (p *loopbackUDP) LocalAddr() net.Addr  { return p.socket.LocalAddr() }
func (p *loopbackUDP) RemoteAddr() net.Addr { return p.peer }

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
	if len(os.Args) < 3 || len(os.Args) > 5 {
		panic("expected key mode and TLS version, optionally negotiation and CBC auth")
	}
	deadline := time.AfterFunc(15*time.Second, func() {
		fmt.Fprintln(os.Stderr, "OpenVPN TCP TLS fixture timed out")
		os.Exit(1)
	})
	defer deadline.Stop()
	name, tlsVersion := os.Args[1], tls.VersionTLS13
	mode := ""
	if len(os.Args) >= 4 {
		mode = os.Args[3]
	}
	negotiating := mode != "" && mode != "udp-stream"
	rekey := negotiating && (os.Args[3] == "tcp-rekey" || os.Args[3] == "udp-rekey")
	delayedRekey := mode == "async-client-rekey-delayed"
	fullRekey := mode == "async-client-rekey" || mode == "udp-async-client-rekey" || delayedRekey
	pendingReset := mode == "udp-push-reordered"
	terminalControl := mode == "async-auth-close"
	dataCipher, dataAuth := openvpn.CipherAES192GCM, openvpn.AuthSHA256
	if len(os.Args) == 5 {
		dataCipher, dataAuth = openvpn.CipherAES192CBC, os.Args[4]
		if dataAuth == "" {
			dataAuth = openvpn.AuthSHA256
		}
	}
	compLZO := ""
	if negotiating && (os.Args[3] == "tcp-lzo" || os.Args[3] == "udp-lzo") {
		compLZO = openvpn.CompLzoYes
	}
	if os.Args[2] == "12" {
		tlsVersion = tls.VersionTLS12
	}
	certificate, root, err := certificates()
	if err != nil {
		panic(err)
	}
	var lostResetAt time.Time
	var packetIO openvpn.PacketIO
	var delayedPush *loopbackUDP
	transport := openvpn.ProtoTCP
	if mode == "udp-negotiate" || mode == "udp-lzo" || mode == "udp-rekey" || mode == "udp-stream" || mode == "udp-async-negotiate" || mode == "udp-async-client-rekey" || pendingReset {
		transport = openvpn.ProtoUDP
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s\t%x\n", socket.LocalAddr(), root)
		first := make([]byte, 65_536)
		count, client, err := socket.ReadFromUDP(first)
		if err != nil || count == 0 {
			panic(fmt.Sprintf("expected UDP client reset: %v", err))
		}
		opcode := openvpn.Opcode(first[0] >> openvpn.OpcodeShift)
		if opcode != openvpn.PControlHardResetClientV2 && opcode != openvpn.PControlHardResetClientV3 {
			panic("expected first UDP packet to be a client reset")
		}
		lostResetAt = time.Now()
		link := &loopbackUDP{socket: socket, peer: client, dropRekey: rekey || fullRekey || pendingReset}
		packetIO = link
		if pendingReset {
			delayedPush = link
		}
	} else {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		defer listener.Close()
		fmt.Printf("%s\t%x\n", listener.Addr(), root)
		connection, err := listener.Accept()
		if err != nil {
			panic(err)
		}
		packetIO = openvpn.NewTCPPacketIO(connection)
	}
	packets := &clientResetIO{PacketIO: packetIO}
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
	if !lostResetAt.IsZero() && time.Since(lostResetAt) < 850*time.Millisecond {
		panic("received UDP reset retry before its resend interval")
	}
	if _, err := channel.Send(ctx, openvpn.PControlHardResetServerV2, nil); err != nil {
		panic(err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate}, MinVersion: uint16(tlsVersion), MaxVersion: uint16(tlsVersion),
	}
	stream := tls.Server(openvpn.NewControlConn(channel), tlsConfig)
	if err := stream.Handshake(); err != nil {
		panic(err)
	}
	if strings.HasPrefix(mode, "auth-wait-") {
		if err := serveDeferredAuth(stream, mode); err != nil {
			panic(fmt.Errorf("%s: %w", mode, err))
		}
		return
	}
	if rekey {
		if err := serveTLSRekey(ctx, stream, tlsConfig, mux, channel, crypt, client, server, func(fresh *tls.Conn) error {
			return serveRekeyData(fresh, mux, client, server, transport, dataCipher, dataAuth, nil, 0)
		}); err != nil {
			panic(err)
		}
		return
	}
	if negotiating {
		earlyData := mode == "async-negotiate" || mode == "udp-async-negotiate" || fullRekey || terminalControl || pendingReset
		var after func(*openvpn.DataChannel) error
		if fullRekey || pendingReset {
			oldStream := stream
			if pendingReset {
				oldStream = nil
			}
			var delay time.Duration
			if delayedRekey {
				delay = time.Second
			}
			after = func(old *openvpn.DataChannel) error {
				return serveTLSRekey(ctx, oldStream, tlsConfig, mux, channel, crypt, client, server, func(fresh *tls.Conn) error {
					return serveRekeyData(fresh, mux, client, server, transport, dataCipher, dataAuth, old, delay)
				})
			}
		}
		if terminalControl {
			after = func(*openvpn.DataChannel) error {
				for _, fragment := range []string{"AUTH_FA", "ILED,fixture\x00"} {
					if _, err := stream.Write([]byte(fragment)); err != nil {
						return err
					}
				}
				// Keep the local fixture transport alive until Rust observes the control error.
				if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
					return err
				}
				fmt.Println("confirmed")
				return nil
			}
		}
		if err := serveNegotiation(stream, mux, client, server, transport, dataCipher, dataAuth, compLZO, earlyData, delayedPush, after); err != nil {
			panic(err)
		}
		return
	}
	request := bytes.Repeat([]byte{0x12, 0x34, 0x56}, 4096)
	input := make([]byte, len(request))
	if _, err := io.ReadFull(stream, input); err != nil || !bytes.Equal(request, input) {
		panic(fmt.Sprintf("read client payload: %v", err))
	}
	if _, err := stream.Write(bytes.Repeat([]byte{0x78, 0x9a, 0xbc}, 4096)); err != nil {
		panic(err)
	}
	if err := confirmExchange(stream); err != nil {
		panic(err)
	}
}

func serveTLSRekey(ctx context.Context, old *tls.Conn, tlsConfig *tls.Config, mux *openvpn.PacketMux, channel *openvpn.ControlChannel, crypt openvpn.ControlCryptor, clientID, serverID openvpn.SessionID, transfer func(*tls.Conn) error) error {
	if old != nil {
		if _, err := old.Write([]byte("retiring TLS payload")); err != nil {
			return err
		}
	}
	const epoch = 1
	channel.AdoptKeyID(epoch)
	if err := channel.SendSoftReset(ctx); err != nil {
		return err
	}
	for {
		wire, err := mux.ReadPacket(ctx)
		if err != nil {
			return err
		}
		if len(wire) == 0 || openvpn.Opcode(wire[0]>>openvpn.OpcodeShift) != openvpn.PControlSoftResetV1 {
			continue
		}
		reset, _, _, err := openvpn.DecodeControlPacket(crypt, wire)
		if err != nil {
			return err
		}
		if reset.KeyID != epoch || reset.MessageID != 0 || reset.LocalSession != clientID ||
			reset.AckRemoteSession != serverID || len(reset.AckIDs) != 1 || reset.AckIDs[0] != 0 {
			return fmt.Errorf("invalid client reply to soft reset")
		}
		break
	}
	channel.MarkReceived(0)
	channel.QueueAck(0)
	fresh := tls.Server(openvpn.NewControlConn(channel), tlsConfig)
	if err := fresh.Handshake(); err != nil {
		return err
	}
	if fresh.ConnectionState().DidResume {
		return fmt.Errorf("fixture requires a full TLS handshake for the new epoch")
	}
	return transfer(fresh)
}

func prepareKeyMethodReply(tlsStream *tls.Conn, expectedFields ...string) (openvpn.KeySource2, []byte, error) {
	var sources openvpn.KeySource2
	var header [5]byte
	if _, err := io.ReadFull(tlsStream, header[:]); err != nil {
		return sources, nil, err
	}
	if header != [5]byte{0, 0, 0, 0, openvpn.KeyMethod2} {
		return sources, nil, fmt.Errorf("unexpected key method header")
	}
	for _, random := range [][]byte{
		sources.Client.PreMaster[:], sources.Client.Random1[:], sources.Client.Random2[:],
	} {
		if _, err := io.ReadFull(tlsStream, random); err != nil {
			return sources, nil, err
		}
	}
	for _, expected := range expectedFields {
		text, err := readFrame(tlsStream)
		if err != nil || !bytes.Equal(text, []byte(expected+"\x00")) {
			return sources, nil, fmt.Errorf("unexpected key method field: %v", err)
		}
	}
	for _, random := range [][]byte{sources.Server.Random1[:], sources.Server.Random2[:]} {
		if _, err := io.ReadFull(rand.Reader, random); err != nil {
			return sources, nil, err
		}
	}
	reply := append(header[:], sources.Server.Random1[:]...)
	reply = append(reply, sources.Server.Random2[:]...)
	peerOptions := []byte("V4,dev-type tun,tls-server\x00")
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(peerOptions)))
	reply = append(reply, peerOptions...)
	reply = append(reply, 0, 0, 0, 0, 0, 0)
	return sources, reply, nil
}

func serveRekeyData(fresh *tls.Conn, mux *openvpn.PacketMux, clientID, serverID openvpn.SessionID, transport, dataCipher, auth string, oldData *openvpn.DataChannel, delay time.Duration) error {
	primary := dataCipher
	acceptedToken := "old-token"
	var preferred []string
	if oldData != nil {
		primary = openvpn.CipherAES128GCM
		preferred = []string{primary, dataCipher}
		acceptedToken = "late-token"
	}
	options := openvpn.InstallScriptOptionsString(transport, primary, auth, "")
	peerInfo := openvpn.InstallScriptPeerInfo(primary, preferred, "", nil)
	sources, reply, err := prepareKeyMethodReply(fresh, options, "cached-user", acceptedToken, peerInfo)
	if err != nil {
		return err
	}
	reply = append(reply, "AUTH_PENDING,timeout 75\x00"...)
	if transport == openvpn.ProtoTCP {
		reply = append(reply, "PUSH_REPLY,auth-token new-token,push-continuation 2\x00"...)
	}
	if _, err := fresh.Write(reply); err != nil {
		return err
	}
	if transport == openvpn.ProtoTCP {
		time.Sleep(delay)
		if _, err := fresh.Write([]byte("PUSH_REPLY,auth-token-user cm90YXRlZC11c2Vy,push-continuation 1\x00INFO")); err != nil {
			return err
		}
	}
	const peerID = 42
	keySize := openvpn.CipherKeyLength(dataCipher)
	keys, err := openvpn.DeriveClientKeyMaterial(sources, clientID, serverID, keySize)
	if err != nil {
		return err
	}
	newData, err := openvpn.NewDataChannel(&openvpn.KeyMaterial{
		SendCipherKey: keys.RecvCipherKey, SendHMACKey: keys.RecvHMACKey,
		RecvCipherKey: keys.SendCipherKey, RecvHMACKey: keys.SendHMACKey,
	}, dataCipher, auth, peerID, 1)
	if err != nil {
		return err
	}
	if oldData == nil {
		oldData, err = openvpn.NewDataChannel(&openvpn.KeyMaterial{
			SendCipherKey: bytes.Repeat([]byte{0x2e}, keySize), SendHMACKey: bytes.Repeat([]byte{0x3e}, 64),
			RecvCipherKey: bytes.Repeat([]byte{0x1e}, keySize), RecvHMACKey: bytes.Repeat([]byte{0x4e}, 64),
		}, dataCipher, auth, peerID, 0)
		if err != nil {
			return err
		}
	}
	ctx := context.Background()
	read := func(channel *openvpn.DataChannel, keyID uint8, name string) error {
		wire, err := mux.ReadDataPacket(ctx)
		if err != nil {
			return err
		}
		if len(wire) == 0 || wire[0]&openvpn.KeyIDMask != keyID {
			return fmt.Errorf("unexpected epoch for %q", name)
		}
		payload, err := channel.Decrypt(wire)
		if err != nil || string(payload) != name {
			return fmt.Errorf("rekey data payload %q: %v", name, err)
		}
		return nil
	}
	if err := read(oldData, 0, "client before activation"); err != nil {
		return err
	}
	for index, data := range []*openvpn.DataChannel{oldData, newData} {
		wire, err := data.Encrypt([]byte(fmt.Sprintf("server epoch %d", index)))
		if err != nil {
			return err
		}
		if err := mux.WriteDataPacket(ctx, wire); err != nil {
			return err
		}
	}
	if err := read(newData, 1, "client after activation"); err != nil {
		return err
	}
	request := make([]byte, 4096)
	if _, err := io.ReadFull(fresh, request); err != nil || !bytes.Equal(request, bytes.Repeat([]byte{0x93}, len(request))) {
		return fmt.Errorf("read TLS after key-method exchange: %v", err)
	}
	if _, err := fresh.Write(bytes.Repeat([]byte{0x8e}, len(request))); err != nil {
		return err
	}
	return confirmExchange(fresh)
}

func serveDeferredAuth(stream *tls.Conn, mode string) error {
	const primary = openvpn.CipherAES128GCM
	options := openvpn.InstallScriptOptionsString(openvpn.ProtoTCP, primary, openvpn.AuthSHA256, "")
	peerInfo := openvpn.InstallScriptPeerInfo(primary, []string{primary, openvpn.CipherAES192GCM}, "", nil)
	_, reply, err := prepareKeyMethodReply(stream, options, "fixture", "fixture-password", peerInfo)
	if err != nil {
		return err
	}
	first, update := "1", "3"
	switch mode {
	case "auth-wait-shorten":
		first, update = "4", "1"
	case "auth-wait-zero":
		first, update = "4", "0"
	case "auth-wait-extend":
	default:
		return fmt.Errorf("unknown deferred authentication fixture %q", mode)
	}
	if _, err := stream.Write(append(reply, ("AUTH_PENDING,timeout " + first + "\x00")...)); err != nil {
		return err
	}
	request := make([]byte, len("PUSH_REQUEST\x00"))
	if _, err := io.ReadFull(stream, request); err != nil || string(request) != "PUSH_REQUEST\x00" {
		return fmt.Errorf("expected PUSH_REQUEST: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := stream.Write([]byte("AUTH_PENDING,timeout " + update + "\x00")); err != nil {
		return err
	}
	if mode == "auth-wait-extend" {
		time.Sleep(time.Second)
		if _, err := stream.Write([]byte("PUSH_REPLY,ifconfig 10.42.0.17 255.255.255.0,peer-id 42,cipher AES-192-GCM\x00")); err != nil {
			return err
		}
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		return err
	}
	fmt.Println("confirmed")
	return nil
}

func serveNegotiation(tlsStream *tls.Conn, mux *openvpn.PacketMux, clientID, serverID openvpn.SessionID, transport, dataCipher, dataAuth, compLZO string, earlyData bool, delayedPush *loopbackUDP, after func(*openvpn.DataChannel) error) error {
	const primary = openvpn.CipherAES128GCM
	options := openvpn.InstallScriptOptionsString(transport, primary, dataAuth, compLZO)
	peerInfo := openvpn.InstallScriptPeerInfo(primary, []string{primary, dataCipher}, compLZO, nil)
	sources, reply, err := prepareKeyMethodReply(tlsStream, options, "fixture", "fixture-password", peerInfo)
	if err != nil {
		return err
	}
	reply = append(reply, []byte("AUTH_PENDING,timeout 75\x00"+
		"PUSH_REPLY,ifconfig 10.42.0.17 255.255.255.0,peer-id 42,push-continuation 2\x00")...)
	if _, err := tlsStream.Write(reply); err != nil {
		return err
	}
	request := make([]byte, len("PUSH_REQUEST\x00"))
	if _, err := io.ReadFull(tlsStream, request); err != nil || string(request) != "PUSH_REQUEST\x00" {
		return fmt.Errorf("expected PUSH_REQUEST: %v", err)
	}
	keys, err := openvpn.DeriveClientKeyMaterial(sources, clientID, serverID, 24)
	if err != nil {
		return err
	}
	reversed := &openvpn.KeyMaterial{
		SendCipherKey: keys.RecvCipherKey, SendHMACKey: keys.RecvHMACKey,
		RecvCipherKey: keys.SendCipherKey, RecvHMACKey: keys.SendHMACKey,
	}
	channel, err := openvpn.NewDataChannel(reversed, dataCipher, dataAuth, 42, 0)
	if err != nil {
		return err
	}
	if earlyData {
		wire, err := channel.Encrypt([]byte("queued before push"))
		if err != nil {
			return err
		}
		if err := mux.WriteDataPacket(context.Background(), wire); err != nil {
			return err
		}
	}
	update := ""
	if after != nil {
		update = "auth-token old-token,auth-token-user Y2FjaGVkLXVzZXI=,"
	}
	if delayedPush != nil {
		update = "auth-token late-token,auth-token-user Y2FjaGVkLXVzZXI=,"
		delayedPush.writeMu.Lock()
		delayedPush.reorderReset = true
		delayedPush.writeMu.Unlock()
	}
	if _, err := tlsStream.Write([]byte("PUSH_REPLY,ifconfig-ipv6 fd42::17/64," + update +
		"data-ciphers " + dataCipher + ":AES-128-GCM,push-continuation 1\x00INFO")); err != nil {
		return err
	}
	if delayedPush != nil {
		if _, err := tlsStream.Write([]byte("_continued\x00")); err != nil {
			return err
		}
		return after(channel)
	}
	var ping []byte
	if compLZO != "" {
		wire, err := mux.ReadDataPacket(context.Background())
		if err != nil {
			return err
		}
		ping, err = channel.Decrypt(wire)
		if err != nil || !openvpn.IsPingPacket(ping) {
			return fmt.Errorf("expected OpenVPN data-channel ping: %v", err)
		}
	}
	wire, err := mux.ReadDataPacket(context.Background())
	if err != nil {
		return err
	}
	plain, err := channel.Decrypt(wire)
	clientPayload, serverPayload := []byte("client data key"), []byte("server data key")
	if compLZO != "" {
		clientPayload = append([]byte{0xfa}, clientPayload...)
		serverPayload = append([]byte{0x66}, lzo.Compress1X(bytes.Repeat(serverPayload, 60))...)
		if len(serverPayload) >= 60*len("server data key") {
			return fmt.Errorf("Go LZO fixture did not compress the packet")
		}
	}
	if err != nil || !bytes.Equal(plain, clientPayload) {
		return fmt.Errorf("client derived data key: %v", err)
	}
	if len(ping) != 0 {
		wire, err := channel.Encrypt(ping)
		if err != nil {
			return err
		}
		if err := mux.WriteDataPacket(context.Background(), wire); err != nil {
			return err
		}
	}
	response, err := channel.Encrypt(serverPayload)
	if err != nil {
		return err
	}
	control := make([]byte, len("client-control\x00"))
	if _, err := io.ReadFull(tlsStream, control); err != nil || string(control) != "client-control\x00" {
		return fmt.Errorf("expected interleaved client control text: %v", err)
	}
	if _, err := tlsStream.Write([]byte("_continued\x00")); err != nil {
		return err
	}
	if err := mux.WriteDataPacket(context.Background(), response); err != nil {
		return err
	}
	if after != nil {
		if err := readConfirmation(tlsStream); err != nil {
			return err
		}
		for _, part := range []string{"PUSH_REPLY,auth-token ", "late-token\x00"} {
			if _, err := tlsStream.Write([]byte(part)); err != nil {
				return err
			}
		}
		return after(channel)
	}
	return confirmExchange(tlsStream)
}

func confirmExchange(stream *tls.Conn) error {
	if err := readConfirmation(stream); err != nil {
		return err
	}
	fmt.Println("confirmed")
	return nil
}

func readConfirmation(stream *tls.Conn) error {
	var received [1]byte
	if _, err := io.ReadFull(stream, received[:]); err != nil {
		return err
	}
	if received[0] != 0x7f {
		return fmt.Errorf("unexpected final client byte: %x", received[0])
	}
	return nil
}

func readFrame(reader io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(reader, body)
	return body, err
}
