// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"google.golang.org/protobuf/proto"
)

const (
	mahoroCarrierUser      = "loopback-user"
	mahoroCarrierPassword  = "fixture-password"
	mahoroCarrierSessionID = 0x4a61c392
)

var (
	mahoroCarrierRequest = []byte{5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90}
	mahoroCarrierReply   = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	mahoroCarrierData    = bytes.Repeat([]byte("ordinary Mieru\x00\xff data"), 1024)
)

func TestMahoroMieruTCPCarrier(t *testing.T) {
	peer := os.Getenv("MAHORO_MIERU_CARRIER_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_CARRIER_PEER must point to the Rust carrier_peer example")
	}
	for _, role := range []string{"client", "server"} {
		for epoch, name := range []string{"previous", "current", "next"} {
			t.Run(fmt.Sprintf("rust-%s/%s", role, name), func(t *testing.T) {
				mahoroMieruCarrier(t, peer, role, epoch)
			})
		}
	}
}

func mahoroMieruCarrier(t *testing.T, peer, rustRole string, epoch int) {
	t.Helper()
	// The host clock remains intact. Avoid a rollover during a measured
	// adjacent-key exchange by waiting only when very near the boundary.
	if remaining := time.Until(time.Now().Round(2 * time.Minute).Add(time.Minute)); remaining < 2*time.Second {
		time.Sleep(remaining + 20*time.Millisecond)
	}
	keyMinute := time.Now().Unix() / 60
	if rustRole == "client" {
		keyMinute += int64(epoch-1) * 2
	}
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peerCmd := exec.CommandContext(ctx, peer, rustRole, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), strconv.FormatInt(keyMinute, 10))
	peerOutput := new(bytes.Buffer)
	peerCmd.Stdout = peerOutput
	peerCmd.Stderr = peerOutput
	if err := peerCmd.Start(); err != nil {
		t.Fatal(err)
	}
	var peerWaited bool
	defer func() {
		if !peerWaited {
			cancel()
			if err := peerCmd.Wait(); err != nil {
				t.Logf("Rust peer stopped: %v\n%s", err, peerOutput)
			}
		}
	}()
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	if rustRole == "client" {
		mux := NewMux(false).SetServerUsers(map[string]*appctlpb.User{
			mahoroCarrierUser: {Name: proto.String(mahoroCarrierUser), Password: proto.String(mahoroCarrierPassword)},
		})
		// The pinned registry must identify the account through ordinary
		// username hint and authenticated metadata handling.
		mux.serverUsers.SetHintMandatory(true)
		stream := mux.serverWrapTCPConn(conn, 1400, nil).(*StreamUnderlay)
		defer stream.Close()
		first := mahoroExpectCarrierSegment(t, stream, openSessionRequest, 0, mahoroCarrierRequest)
		if !first.serverUserAuthentication.Valid() || first.serverUserAuthentication.Policy().Name() != mahoroCarrierUser {
			t.Fatal("Go did not authenticate the configured user")
		}
		first.serverUserAuthentication.Record()
		mahoroWriteCarrierSegment(t, stream, openSessionResponse, 0, nil)
		mahoroWriteCarrierSegment(t, stream, dataServerToClient, 1, mahoroCarrierReply)
		mahoroExpectCarrierSegment(t, stream, dataClientToServer, 1, mahoroCarrierData)
		mahoroWriteCarrierSegment(t, stream, dataServerToClient, 2, mahoroCarrierData)
		mahoroExpectCarrierSegment(t, stream, closeSessionRequest, 2, nil)
		mahoroWriteCarrierSegment(t, stream, closeSessionResponse, 3, nil)
	} else {
		credential := cipher.HashPassword([]byte(mahoroCarrierPassword), []byte(mahoroCarrierUser))
		blocks, err := cipher.BlockCipherListFromPassword(credential, false)
		if err != nil {
			t.Fatal(err)
		}
		block := blocks[epoch]
		block.SetBlockContext(cipher.BlockContext{UserName: mahoroCarrierUser})
		stream := &StreamUnderlay{baseUnderlay: *newBaseUnderlay(true, 1400, nil), conn: conn, block: block}
		mahoroWriteCarrierSegment(t, stream, openSessionRequest, 0, mahoroCarrierRequest)
		mahoroExpectCarrierSegment(t, stream, openSessionResponse, 0, nil)
		mahoroExpectCarrierSegment(t, stream, dataServerToClient, 1, mahoroCarrierReply)
		mahoroWriteCarrierSegment(t, stream, dataClientToServer, 1, mahoroCarrierData)
		mahoroExpectCarrierSegment(t, stream, dataServerToClient, 2, mahoroCarrierData)
		mahoroWriteCarrierSegment(t, stream, closeSessionRequest, 2, nil)
		mahoroExpectCarrierSegment(t, stream, closeSessionResponse, 3, nil)
	}
	err = peerCmd.Wait()
	peerWaited = true
	if err != nil {
		t.Fatalf("Rust peer: %v\n%s", err, peerOutput)
	}
}

func mahoroExpectCarrierSegment(t *testing.T, stream *StreamUnderlay, protocol protocolType, sequence uint32, payload []byte) *segment {
	t.Helper()
	got, err := stream.readOneSegment()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("missing peer segment")
	}
	session, sidErr := got.SessionID()
	seq, seqErr := got.Seq()
	if sidErr != nil || seqErr != nil || got.Protocol() != protocol || session != mahoroCarrierSessionID ||
		seq != sequence || !bytes.Equal(got.payload, payload) {
		t.Fatalf("received unexpected type, session, sequence or payload for segment %v/%d", protocol, sequence)
	}
	return got
}

func mahoroWriteCarrierSegment(t *testing.T, stream *StreamUnderlay, protocol protocolType, sequence uint32, payload []byte) {
	t.Helper()
	var header metadata
	base := baseStruct{protocol: uint8(protocol)}
	if isSessionProtocol(protocol) {
		header = &sessionStruct{
			baseStruct: base,
			sessionID:  mahoroCarrierSessionID,
			seq:        sequence,
			statusCode: uint8(statusOK),
			payloadLen: uint16(len(payload)),
		}
	} else {
		header = &dataAckStruct{
			baseStruct: base,
			sessionID:  mahoroCarrierSessionID,
			seq:        sequence,
			unAckSeq:   1,
			windowSize: 4096,
			payloadLen: uint16(len(payload)),
		}
	}
	if err := stream.writeOneSegment(&segment{metadata: header, payload: payload, transport: common.StreamTransport}); err != nil {
		t.Fatal(err)
	}
}
