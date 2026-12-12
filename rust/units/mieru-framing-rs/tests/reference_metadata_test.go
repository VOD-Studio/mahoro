// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"google.golang.org/protobuf/proto"
)

func TestMahoroMieruTCPMetadata(t *testing.T) {
	const fixtureMinute = 30000000
	const sessionID = 0x4a61c392
	emit := func(name string, original, decoded metadata) {
		t.Helper()
		before := uint32(time.Now().Unix() / 60)
		wire := original.Marshal()
		after := uint32(time.Now().Unix() / 60)
		if actual := binary.BigEndian.Uint32(wire[2:6]); actual < before || actual > after {
			t.Fatalf("%s: timestamp %d outside [%d, %d]", name, actual, before, after)
		}
		if err := decoded.Unmarshal(wire); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(decoded, original) {
			t.Fatalf("%s: decoded %v, expected %v", name, decoded, original)
		}
		// Preserve a deterministic corpus while checking live time above.
		binary.BigEndian.PutUint32(wire[2:6], fixtureMinute)
		fmt.Printf("TCP_METADATA %s %x\n", name, wire)
	}
	for _, item := range []struct {
		name     string
		protocol protocolType
		sequence uint32
		payload  uint16
		padding  uint8
	}{
		{"open-request", openSessionRequest, 0, 19, 13},
		{"open-response", openSessionResponse, 0, 10, 0},
		{"close-request", closeSessionRequest, 3, 0, 8},
		{"close-response", closeSessionResponse, 3, 0, 11},
	} {
		emit(item.name, &sessionStruct{
			baseStruct: baseStruct{protocol: uint8(item.protocol)},
			sessionID:  sessionID,
			seq:        item.sequence,
			statusCode: uint8(statusOK),
			payloadLen: item.payload,
			suffixLen:  item.padding,
		}, &sessionStruct{})
	}
	for _, item := range []struct {
		name                         string
		protocol                     protocolType
		sequence, acknowledgedBefore uint32
		window, payload              uint16
		fragment, prefix, suffix     uint8
	}{
		{"client-data-first", dataClientToServer, 1, 1, 4095, 1400, 1, 31, 0},
		{"client-data-last", dataClientToServer, 2, 1, 4095, 601, 0, 0, 75},
		{"server-data", dataServerToClient, 1, 3, 4096, 308, 0, 7, 42},
	} {
		emit(item.name, &dataAckStruct{
			baseStruct: baseStruct{protocol: uint8(item.protocol)},
			sessionID:  sessionID,
			seq:        item.sequence,
			unAckSeq:   item.acknowledgedBefore,
			windowSize: item.window,
			fragment:   item.fragment,
			prefixLen:  item.prefix,
			payloadLen: item.payload,
			suffixLen:  item.suffix,
		}, &dataAckStruct{})
	}
}

type mahoroLoopbackListener struct{ net.Listener }

func (l mahoroLoopbackListener) Listen(_ context.Context, _, address string) (net.Listener, error) {
	if address != l.Addr().String() {
		return nil, fmt.Errorf("unexpected listen address %q", address)
	}
	return l.Listener, nil
}

func TestMahoroMieruSingleTCPSession(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const username, password = "loopback-user", "fixture-password"
	server := NewMux(false).
		SetServerUsers(map[string]*appctlpb.User{
			username: {Name: proto.String(username), Password: proto.String(password)},
		}).
		SetStreamListenerFactory(mahoroLoopbackListener{listener}).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.StreamTransport, listener.Addr(), nil)})
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	client := NewMux(true).
		SetClientUserNamePassword(username, cipher.HashPassword([]byte(password), []byte(username))).
		SetClientMultiplexFactor(0).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.StreamTransport, nil, listener.Addr())})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	request := []byte("ordinary Mieru application data")
	if n, err := stream.Write(request); err != nil || n != len(request) {
		t.Fatalf("client write: %d, %v", n, err)
	}
	accepted, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if err := accepted.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(request))
	if _, err := io.ReadFull(accepted, buf); err != nil || !bytes.Equal(buf, request) {
		t.Fatalf("server read: %q, %v", buf, err)
	}
	if name := accepted.(*Session).UserName(); name != username {
		t.Fatalf("authenticated as %q", name)
	}
	if n, err := accepted.Write(buf); err != nil || n != len(buf) {
		t.Fatalf("server write: %d, %v", n, err)
	}
	if _, err := io.ReadFull(stream, buf); err != nil || !bytes.Equal(buf, request) {
		t.Fatalf("client read: %q, %v", buf, err)
	}
}
