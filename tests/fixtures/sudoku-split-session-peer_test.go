package httpmask

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMahoroSplitSessionUploadRetryAfterPartialRead(t *testing.T) {
	const token = "upload-retry"
	server := NewTunnelServer(TunnelServerOptions{})
	app, pipe := newHalfPipe()
	sess := server.sessionAdd(token, pipe)
	defer app.Close()
	defer server.sessionClose(token)
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))

	if err := server.writeSessionUpload(token, sess, 2, nil); !errors.Is(err, errUploadSequenceGap) {
		t.Fatalf("gap before first upload: %v", err)
	}

	client, original := net.Pipe()
	defer client.Close()
	defer original.Close()
	firstDone := make(chan error, 1)
	go func() {
		_, _, err := server.push(original, token, 1, strings.NewReader("upload"), 6, streamCodec)
		firstDone <- err
	}()
	part := make([]byte, 3)
	if _, err := io.ReadFull(app, part); err != nil || string(part) != "upl" {
		t.Fatalf("first upload prefix = %q, %v", part, err)
	}
	select {
	case err := <-firstDone:
		t.Fatalf("upload acknowledged before app read the rest: %v", err)
	default:
	}
	_ = client.Close()
	retryDone := make(chan error, 1)
	go func() {
		retryDone <- server.writeSessionUpload(token, sess, 1, []byte("overlap"))
	}()
	if _, err := io.ReadFull(app, part); err != nil || string(part) != "oad" {
		t.Fatalf("first upload suffix = %q, %v", part, err)
	}
	for _, result := range []<-chan error{firstDone, retryDone} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("original upload or duplicate was not acknowledged")
		}
	}
	if err := server.writeSessionUpload(token, sess, 2, nil); err != nil {
		t.Fatalf("next sequence did not advance: %v", err)
	}
}

func TestMahoroSplitSessionReplaysAFrameAfterResponseReset(t *testing.T) {
	for _, tc := range []struct {
		name  string
		codec sessionCodec
	}{
		{"stream", streamCodec},
		{"poll", pollCodec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const token = "response-reset"
			server := NewTunnelServer(TunnelServerOptions{PullReadTimeout: 2 * time.Second})
			app, pipe := newHalfPipe()
			server.sessionAdd(token, pipe)
			defer app.Close()
			defer server.sessionClose(token)

			startPull := func() (net.Conn, *bufio.Reader, *http.Response, <-chan error) {
				client, raw := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = raw.Close() })
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				done := make(chan error, 1)
				go func() {
					_, _, err := server.pull(raw, token, tc.codec)
					done <- err
				}()
				// A complete trailer fits, but reading one byte cannot take a whole frame.
				reader := bufio.NewReaderSize(client, 64)
				res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
				if err != nil || res.StatusCode != http.StatusOK {
					t.Fatalf("pull response: %v, %v", res, err)
				}
				return client, reader, res, done
			}

			first, reader, _, firstDone := startPull()
			payload := bytes.Repeat([]byte("pending"), 64)
			written := make(chan error, 1)
			go func() {
				_, err := app.Write(payload)
				written <- err
			}()
			if _, err := reader.ReadByte(); err != nil {
				t.Fatalf("first pull frame did not start: %v", err)
			}
			_ = first.Close()
			for _, result := range []<-chan error{written, firstDone} {
				select {
				case err := <-result:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("reset pull did not release the tunnel")
				}
			}
			if !server.sessionHas(token) {
				t.Fatal("reset pull removed the session")
			}

			_, _, next, _ := startPull()
			_ = app.CloseWrite()
			got, err := io.ReadAll(next.Body)
			if err != nil {
				t.Fatal(err)
			}
			want := payload
			if tc.codec.poll {
				want = []byte(base64.StdEncoding.EncodeToString(payload) + "\n")
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("replayed body = %q, want %q", got, want)
			}
			if got := next.Trailer.Get(tunnelStreamEOFHeader); got != "1" {
				t.Fatalf("EOF trailer = %q, want 1", got)
			}
		})
	}
}
