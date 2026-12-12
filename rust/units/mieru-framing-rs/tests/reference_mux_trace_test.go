// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"google.golang.org/protobuf/proto"
)

const (
	mahoroMuxA = 101
	mahoroMuxB = 202
	mahoroMuxC = 303
)

var (
	mahoroMuxRequestA = []byte{5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90}
	mahoroMuxRequestB = []byte{5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x91}
	mahoroMuxRequestC = []byte{5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x92}
	mahoroMuxReply    = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
)

func TestMahoroMieruTCPMuxTrace(t *testing.T) {
	mahoroMuxTrace(t, false)
}

func TestMahoroMieruTCPMuxEgressTrace(t *testing.T) {
	mahoroMuxTrace(t, true)
}

func mahoroMuxTrace(t *testing.T, egress bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	clientSocket, serverSocket := net.Pipe()
	clientCapture := &mahoroMuxCapture{Conn: clientSocket}
	serverCapture := &mahoroMuxCapture{Conn: serverSocket}
	t.Cleanup(func() { _ = clientSocket.Close(); _ = serverSocket.Close() })
	go func() {
		<-ctx.Done()
		_ = clientSocket.Close()
		_ = serverSocket.Close()
	}()
	const username, password = "mux-fixture", "fixture-password"
	block, err := cipher.BlockCipherFromPassword(cipher.HashPassword([]byte(password), []byte(username)), false)
	if err != nil {
		t.Fatal(err)
	}
	block.SetBlockContext(cipher.BlockContext{UserName: username})
	client := &StreamUnderlay{
		baseUnderlay: *newBaseUnderlay(true, 1400, nil), conn: clientCapture,
		block: block, sessionCleanTicker: time.NewTicker(sessionCleanInterval),
	}
	registry := NewMux(false).SetServerUsers(map[string]*appctlpb.User{
		username: {Name: proto.String(username), Password: proto.String(password)},
	})
	server := registry.serverWrapTCPConn(serverCapture, 1400, nil).(*StreamUnderlay)
	defer client.Close()
	defer server.Close()
	go func() { _ = client.RunEventLoop(ctx) }()
	go func() { _ = server.RunEventLoop(ctx) }()

	type flow struct {
		client *Session
		server net.Conn
	}
	open := func(id uint32, request []byte) flow {
		t.Helper()
		local := NewSession(id, true, 1400, nil, nil)
		if err := client.AddSession(local, nil); err != nil {
			t.Fatal(err)
		}
		mahoroMuxWrite(t, local, request)
		select {
		case remote := <-server.readySessions:
			mahoroMuxRead(t, remote, request)
			if remote.id != id || remote.UserName() != username {
				t.Fatalf("wrong logical session or authenticated identity: %v", remote)
			}
			mahoroMuxWrite(t, remote, mahoroMuxReply)
			mahoroMuxRead(t, local, mahoroMuxReply)
			return flow{local, remote}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return flow{}
		}
	}
	send := func(flow flow, data string) {
		t.Helper()
		mahoroMuxWrite(t, flow.client, []byte(data))
		mahoroMuxRead(t, flow.server, []byte(data))
		if egress {
			mahoroMuxWrite(t, flow.server, []byte(data))
			mahoroMuxRead(t, flow.client, []byte(data))
		}
	}
	readClose := func(recipient net.Conn) {
		t.Helper()
		_ = recipient.SetReadDeadline(time.Now().Add(time.Second))
		var empty [1]byte
		if n, err := recipient.Read(empty[:]); n != 0 || err != io.EOF {
			t.Fatalf("logical close: %d, %v", n, err)
		}
	}
	closeFlow := func(initiator, recipient net.Conn) {
		t.Helper()
		if err := initiator.Close(); err != nil {
			t.Fatal(err)
		}
		readClose(recipient)
	}

	a := open(mahoroMuxA, mahoroMuxRequestA)
	b := open(mahoroMuxB, mahoroMuxRequestB)
	send(a, "A-one")
	send(b, "B-one")
	send(a, "A-two")
	closeFlow(a.client, a.server)
	send(b, "B-after-A")
	c := open(mahoroMuxC, mahoroMuxRequestC)
	send(c, "C-one")
	send(b, "B-after-C")
	if egress {
		// Complete the local close before delivering the client's reciprocal
		// close controls. The application data above has already arrived.
		resume := clientCapture.pauseDelivery()
		err := b.server.Close()
		resume()
		if err != nil {
			t.Fatal(err)
		}
		readClose(b.client)
	} else {
		closeFlow(b.client, b.server)
	}
	closeFlow(c.client, c.server)
	if egress {
		mahoroMuxEmitTrace(t, block.Clone(), clientCapture.snapshot(), "TCP_MUX_EGRESS_INPUT", 13)
		mahoroMuxEmitTrace(t, block.Clone(), serverCapture.snapshot(), "TCP_MUX_EGRESS", 17)
	} else {
		mahoroMuxEmitTrace(t, block.Clone(), clientCapture.snapshot(), "TCP_MUX", 12)
	}
}

func mahoroMuxRead(t *testing.T, stream net.Conn, expected []byte) {
	t.Helper()
	_ = stream.SetReadDeadline(time.Now().Add(time.Second))
	data := make([]byte, len(expected))
	if n, err := io.ReadFull(stream, data); err != nil || !bytes.Equal(data, expected) {
		t.Fatalf("application read: %d bytes, %v", n, err)
	}
}

func mahoroMuxWrite(t *testing.T, stream net.Conn, payload []byte) {
	t.Helper()
	_ = stream.SetWriteDeadline(time.Now().Add(time.Second))
	if n, err := stream.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("application write: %d bytes, %v", n, err)
	}
}

type mahoroMuxCapture struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
	paused <-chan struct{}
}

func (capture *mahoroMuxCapture) Write(payload []byte) (int, error) {
	capture.mu.Lock()
	paused := capture.paused
	capture.mu.Unlock()
	if paused != nil {
		<-paused
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	n, err := capture.Conn.Write(payload)
	if err == nil {
		capture.writes = append(capture.writes, append([]byte(nil), payload[:n]...))
	}
	return n, err
}

func (capture *mahoroMuxCapture) pauseDelivery() func() {
	paused := make(chan struct{})
	capture.mu.Lock()
	capture.paused = paused
	capture.mu.Unlock()
	return func() {
		capture.mu.Lock()
		capture.paused = nil
		close(paused)
		capture.mu.Unlock()
	}
}

func (capture *mahoroMuxCapture) snapshot() [][]byte {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([][]byte(nil), capture.writes...)
}

func mahoroMuxEmitTrace(t *testing.T, decoder cipher.BlockCipher, captured [][]byte, label string, expected int) {
	t.Helper()
	count := 0
	for index, wire := range captured {
		headerLen := MetadataLength + cipher.DefaultOverhead
		if index == 0 {
			headerLen += cipher.DefaultNonceSize
		}
		header, err := decoder.Decrypt(wire[:headerLen])
		if err != nil {
			t.Fatal(err)
		}
		var prefix, length int
		var action string
		switch protocolType(header[0]) {
		case openSessionRequest, openSessionResponse, closeSessionRequest, closeSessionResponse:
			var control sessionStruct
			if err := control.Unmarshal(header); err != nil {
				t.Fatal(err)
			}
			if control.Protocol() == closeSessionResponse && label != "TCP_MUX_EGRESS" &&
				(label != "TCP_MUX_EGRESS_INPUT" || control.sessionID != mahoroMuxB) {
				continue
			}
			action = "open"
			switch control.Protocol() {
			case closeSessionRequest:
				action = "close"
			case closeSessionResponse:
				action = "close-response"
			}
			length = int(control.payloadLen)
			header[17] = 0
		case dataClientToServer, dataServerToClient:
			var data dataAckStruct
			if err := data.Unmarshal(header); err != nil {
				t.Fatal(err)
			}
			action = "data"
			prefix, length = int(data.prefixLen), int(data.payloadLen)
			header[21], header[24] = 0, 0
		default:
			t.Fatalf("unexpected normal mux record %d", header[0])
		}
		payload := "-"
		if length != 0 {
			at := headerLen + prefix
			plaintext, err := decoder.Decrypt(wire[at : at+length+cipher.DefaultOverhead])
			if err != nil {
				t.Fatal(err)
			}
			payload = fmt.Sprintf("%x", plaintext)
		}
		binary.BigEndian.PutUint32(header[2:6], 30000000)
		fmt.Printf("%s %s %x %s\n", label, action, header, payload)
		count++
	}
	if count != expected {
		t.Fatalf("recorded %d mux frames, expected %d", count, expected)
	}
}
