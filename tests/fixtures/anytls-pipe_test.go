package session

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/anytls/padding"
)

func writePipeFixtureFrame(conn net.Conn, command byte, id uint32, data []byte) error {
	frame := make([]byte, headerOverHeadSize+len(data))
	frame[0] = command
	binary.BigEndian.PutUint32(frame[1:5], id)
	binary.BigEndian.PutUint16(frame[5:7], uint16(len(data)))
	copy(frame[headerOverHeadSize:], data)
	_, err := conn.Write(frame)
	return err
}

func TestMahoroAnyTLSPipeDelivery(t *testing.T) {
	peer, connected := net.Pipe()
	defer peer.Close()
	defer connected.Close()
	end := time.Now().Add(3 * time.Second)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(peer.SetDeadline(end))
	check(connected.SetDeadline(end))
	var scheme atomic.Pointer[padding.PaddingFactory]
	if !padding.UpdatePaddingScheme([]byte("stop=0"), &scheme) {
		t.Fatal("invalid fixture padding")
	}
	opened := make(chan *Stream, 1)
	server := NewServerSession(connected, func(stream *Stream) {
		opened <- stream
	}, &scheme)
	go server.Run()
	defer server.Close()

	check(writePipeFixtureFrame(peer, cmdSettings, 0, []byte("v=1\npadding-md5="+scheme.Load().Md5)))
	check(writePipeFixtureFrame(peer, cmdSYN, 1, nil))
	var stream *Stream
	select {
	case stream = <-opened:
	case <-time.After(time.Second):
		t.Fatal("stream did not open")
	}
	const deadline = 40 * time.Millisecond
	check(stream.SetReadDeadline(time.Now().Add(deadline)))
	var one [1]byte
	if _, err := stream.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected stream timeout, got %v", err)
	}
	check(stream.SetReadDeadline(time.Time{}))

	readByte := func(want byte) {
		t.Helper()
		_, err := io.ReadFull(stream, one[:])
		check(err)
		if one[0] != want {
			t.Fatalf("got byte %q, want %q", one[0], want)
		}
	}
	readFrame := func() rawHeader {
		t.Helper()
		var frame rawHeader
		_, err := io.ReadFull(peer, frame[:])
		check(err)
		if frame.Length() != 0 {
			t.Fatalf("unexpected body length %d", frame.Length())
		}
		return frame
	}
	heartbeat := func(id uint32) <-chan error {
		sent := make(chan error, 1)
		go func() { sent <- writePipeFixtureFrame(peer, cmdHeartRequest, id, nil) }()
		return sent
	}

	check(writePipeFixtureFrame(peer, cmdPSH, 1, []byte("ab")))
	sent := heartbeat(42)
	readByte('a')
	check(peer.SetReadDeadline(time.Now().Add(deadline)))
	if _, err := peer.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected heartbeat to wait for the last data byte, got %v", err)
	}
	check(peer.SetReadDeadline(end))
	readByte('b')
	check(<-sent)
	if frame := readFrame(); frame.Cmd() != cmdHeartResponse || frame.StreamID() != 42 {
		t.Fatalf("unexpected heartbeat response %x", frame)
	}

	check(writePipeFixtureFrame(peer, cmdPSH, 1, []byte("cd")))
	sent = heartbeat(43)
	readByte('c')
	closed := make(chan error, 1)
	go func() { closed <- stream.Close() }()
	got := map[byte]uint32{}
	for i := 0; i < 2; i++ {
		frame := readFrame()
		got[frame.Cmd()] = frame.StreamID()
	}
	if got[cmdFIN] != 1 || got[cmdHeartResponse] != 43 {
		t.Fatalf("unexpected close and heartbeat frames: %v", got)
	}
	check(<-sent)
	check(<-closed)
}
