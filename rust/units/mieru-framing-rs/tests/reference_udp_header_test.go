// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/protocol/serveruser"
	"google.golang.org/protobuf/proto"
)

const (
	mahoroUDPUser       = "loopback-user"
	mahoroUDPPassword   = "fixture-password"
	mahoroUDPSessionID  = 0x4a61c392
	mahoroUDPTestMinute = 30000000
)

type mahoroUDPFixture struct {
	name         string
	clientOrigin bool
	metadata     metadata
	empty        bool
}

func TestMahoroMieruUDPHeader(t *testing.T) {
	peer := os.Getenv("MAHORO_MIERU_UDP_HEADER_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_UDP_HEADER_PEER must point to the Rust udp_header_peer example")
	}
	// Avoid wrapping the selected key epoch while recording. The fixture
	// uses the real time and leaves the host clock intact.
	if untilRollover := time.Until(time.Now().Round(2 * time.Minute).Add(time.Minute)); untilRollover < 2*time.Second {
		time.Sleep(untilRollover + 20*time.Millisecond)
	}
	minute := time.Now().Unix() / 60
	pass := cipher.HashPassword([]byte(mahoroUDPPassword), []byte(mahoroUDPUser))
	block, err := cipher.BlockCipherFromPassword(pass, true)
	if err != nil {
		t.Fatal(err)
	}
	block.SetBlockContext(cipher.BlockContext{UserName: mahoroUDPUser})
	for _, fixture := range mahoroUDPFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			header := fixture.metadata.Marshal()
			var decoded metadata = &sessionStruct{}
			if isDataAckProtocol(fixture.metadata.Protocol()) {
				decoded = &dataAckStruct{}
			}
			if err := decoded.Unmarshal(header); err != nil {
				t.Fatal(err)
			}
			binary.BigEndian.PutUint32(header[2:6], mahoroUDPTestMinute)
			fmt.Printf("UDP_METADATA %s %x\n", fixture.name, header)
			mahoroUDPHeaderInterop(t, peer, block, minute, fixture)
		})
	}
	t.Run("open-with-data", func(t *testing.T) {
		open := &sessionStruct{
			baseStruct: baseStruct{protocol: uint8(openSessionRequest)},
			sessionID:  mahoroUDPSessionID, payloadLen: 18,
		}
		mahoroUDPHeaderInterop(t, peer, block, minute, mahoroUDPFixture{"open-with-data", true, open, false})
	})
	for mode := uint8(1); mode <= 4; mode++ {
		for _, direction := range []protocolType{dataClientToServerLowEntropy, dataServerToClientLowEntropy} {
			name := fmt.Sprintf("mode-%d-direction-%d", mode, direction)
			t.Run(name, func(t *testing.T) {
				size := (3+uint16(mode))*164 - 1
				data := &dataAckStruct{
					baseStruct: baseStruct{protocol: uint8(direction)},
					sessionID:  mahoroUDPSessionID, seq: 1, unAckSeq: 3, windowSize: 16,
					payloadLen: 1312, extractedPayloadLen: size, lowEntropyMode: mode,
					lowEntropyMaskRotation: 240,
				}
				mahoroUDPHeaderInterop(t, peer, block, minute, mahoroUDPFixture{name, direction == dataClientToServerLowEntropy, data, false})
			})
		}
	}
}

func mahoroUDPFixtures() []mahoroUDPFixture {
	control := func(protocol protocolType, seq uint32, suffix uint8) metadata {
		return &sessionStruct{
			baseStruct: baseStruct{protocol: uint8(protocol)},
			sessionID:  mahoroUDPSessionID, seq: seq, suffixLen: suffix,
		}
	}
	dataAck := func(protocol protocolType, seq uint32, fragment uint8, payload uint16) metadata {
		return &dataAckStruct{
			baseStruct: baseStruct{protocol: uint8(protocol)},
			sessionID:  mahoroUDPSessionID, seq: seq, unAckSeq: 2, windowSize: 4094,
			fragment: fragment, prefixLen: 11, payloadLen: payload, suffixLen: 13,
		}
	}
	return []mahoroUDPFixture{
		{"open-request", true, control(openSessionRequest, 0, 7), true},
		{"open-response", false, control(openSessionResponse, 0, 19), true},
		{"data-client", true, dataAck(dataClientToServer, 1, 1, 1000), false},
		{"data-server", false, dataAck(dataServerToClient, 1, 0, 13), false},
		{"ack-client", true, dataAck(ackClientToServer, 2, 0, 0), true},
		{"ack-server", false, dataAck(ackServerToClient, 2, 0, 0), true},
		{"close-request", true, control(closeSessionRequest, 3, 9), true},
		{"close-response", false, control(closeSessionResponse, 3, 21), true},
	}
}

func mahoroUDPHeaderInterop(t *testing.T, peer string, block cipher.BlockCipher, minute int64, fixture mahoroUDPFixture) {
	t.Helper()
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55301}
	wire := &mahoroUDPHeaderMemory{remote: remote}
	sender := &PacketUnderlay{
		baseUnderlay: *newBaseUnderlay(fixture.clientOrigin, 1400, nil),
		conn:         wire, block: block, serverAddr: remote,
	}
	item := &segment{metadata: fixture.metadata, transport: common.PacketTransport, block: block}
	var prefix, suffix int
	var size uint16
	switch metadata := item.metadata.(type) {
	case *sessionStruct:
		size = metadata.payloadLen
	case *dataAckStruct:
		size = metadata.payloadLen
		if isLowEntropyProtocol(metadata.Protocol()) {
			size = metadata.extractedPayloadLen
		}
	}
	if (size == 0) != fixture.empty {
		t.Fatalf("fixture payload length %d", size)
	}
	for i := uint16(0); i < size; i++ {
		item.payload = append(item.payload, byte(i))
	}
	if err := sender.writeOneSegment(item, remote); err != nil {
		t.Fatal(err)
	}
	switch metadata := item.metadata.(type) {
	case *sessionStruct:
		suffix = int(metadata.suffixLen)
	case *dataAckStruct:
		prefix, suffix = int(metadata.prefixLen), int(metadata.suffixLen)
	}
	original := wire.packet
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, peer)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%d %x\n", minute, original))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Rust header codec: %v\n%s", err, output)
	}
	rust, err := hex.DecodeString(strings.TrimSpace(string(output)))
	if err != nil {
		t.Fatal(err)
	}
	if len(rust) != len(original) || bytes.Equal(rust[:cipher.DefaultNonceSize], original[:cipher.DefaultNonceSize]) {
		t.Fatal("Rust must preserve the packet size with a fresh datagram nonce")
	}
	goDecoded := mahoroReadUDPHeader(t, block, original, remote, !fixture.clientOrigin)
	rustDecoded := mahoroReadUDPHeader(t, block, rust, remote, !fixture.clientOrigin)
	if !reflect.DeepEqual(goDecoded.metadata, rustDecoded.metadata) || !bytes.Equal(rustDecoded.payload, item.payload) || !bytes.Equal(goDecoded.payload, item.payload) {
		t.Fatalf("decoded metadata differs: %v, %v", goDecoded.metadata, rustDecoded.metadata)
	}
	if !bytes.Equal(original[packetNonHeaderPosition:packetNonHeaderPosition+prefix], rust[packetNonHeaderPosition:packetNonHeaderPosition+prefix]) ||
		!bytes.Equal(original[len(original)-suffix:], rust[len(rust)-suffix:]) {
		t.Fatal("Rust changed the padding bytes")
	}
}

func mahoroReadUDPHeader(t *testing.T, block cipher.BlockCipher, packet []byte, remote *net.UDPAddr, client bool) *segment {
	t.Helper()
	users := &serveruser.Registry{}
	users.SetUsers(map[string]*appctlpb.User{
		mahoroUDPUser: {Name: proto.String(mahoroUDPUser), Password: proto.String(mahoroUDPPassword)},
	})
	reader := &PacketUnderlay{
		baseUnderlay: *newBaseUnderlay(client, 1400, nil),
		conn:         &mahoroUDPHeaderMemory{remote: remote, packet: packet},
		block:        block, serverAddr: remote, serverUsers: users,
	}
	got, _, err := reader.readOneSegment()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("no decoded datagram")
	}
	return got
}

// PacketUnderlay uses this direct in-memory connection for legitimate
// datagrams. No network socket is opened.
type mahoroUDPHeaderMemory struct {
	net.PacketConn
	remote *net.UDPAddr
	packet []byte
}

func (m *mahoroUDPHeaderMemory) ReadFrom(buffer []byte) (int, net.Addr, error) {
	if m.packet == nil {
		return 0, nil, io.EOF
	}
	n := copy(buffer, m.packet)
	m.packet = nil
	return n, m.remote, nil
}

func (m *mahoroUDPHeaderMemory) WriteTo(packet []byte, _ net.Addr) (int, error) {
	m.packet = append([]byte(nil), packet...)
	return len(packet), nil
}

func (m *mahoroUDPHeaderMemory) SetReadDeadline(time.Time) error { return nil }
