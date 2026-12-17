// Overlay into the pinned Go transport/sudoku/obfs/httpmask package.
package httpmask

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/common/pool"
)

func TestMahoroPinnedSplitCodec(t *testing.T) {
	payload := []byte{255, 0, 10, 26, 128}
	for _, tc := range []struct {
		name  string
		dial  splitCodec
		serve sessionCodec
		body  []byte
		chunk []byte
	}{
		{"stream", splitStreamCodec, streamCodec, payload, []byte("5\r\n\xff\x00\n\x1a\x80\r\n")},
		{"poll", splitPollCodec, pollCodec, []byte("/wAKGoA=\n"), []byte("8\r\n/wAKGoA=\r\n1\r\n\n\r\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.dial.appendEncoded(nil, payload); !bytes.Equal(got, tc.body) {
				t.Fatalf("upload: %x", got)
			}
			if got := tc.dial.encodedLen(len(payload)); got != len(tc.body) {
				t.Fatalf("encoded size: %d", got)
			}
			storage := make([]byte, 0, tc.serve.pullFrameSize(len(payload)))
			if got := tc.serve.appendPullFrame(storage, payload); !bytes.Equal(got, tc.chunk) {
				t.Fatalf("pull frame: %x", got)
			}
			var decoded []byte
			readAny, err := tc.dial.readPull(bytes.NewReader(tc.body), func(data []byte) bool {
				decoded = append(decoded, data...)
				_ = pool.Put(data)
				return true
			})
			if !readAny || err != nil || !bytes.Equal(decoded, payload) {
				t.Fatalf("pull payload: %x, %v", decoded, err)
			}
			decoded, err = tc.serve.readUpload(bytes.NewReader(tc.body), int64(len(tc.body)))
			defer pool.Put(decoded)
			if err != nil || !bytes.Equal(decoded, payload) {
				t.Fatalf("upload payload: %x, %v", decoded, err)
			}
		})
	}

	if string(pollKeepaliveEnd) != "1\r\n\n\r\n0\r\n\r\n" ||
		string(pullEnd) != "0\r\n\r\n" ||
		string(pullEndAfterEOF) != "0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n" {
		t.Fatal("unexpected pull terminator")
	}
	var response bytes.Buffer
	if err := writeSessionPullResponseHeader(&response); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 0, pollCodec.pullFrameSize(len(payload)))
	response.Write(pollCodec.appendPullFrame(frame, payload))
	response.Write(pullEndAfterEOF)
	resp, err := http.ReadResponse(bufio.NewReader(&response), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "/wAKGoA=\n" || resp.Trailer.Get(tunnelStreamEOFHeader) != "1" {
		t.Fatalf("decoded HTTP body %q, trailers %v, %v", body, resp.Trailer, err)
	}

	up, err := pollCodec.readUpload(strings.NewReader(" \tQR== \r\n\n Q\rQ==\nQg==\r"), -1)
	defer pool.Put(up)
	if err != nil || string(up) != "AAB" {
		t.Fatalf("poll upload aliases: %q, %v", up, err)
	}
	var down []byte
	readAny, err := readPollPull(strings.NewReader("\n\r\nQR==\r\nQ\rQ==\nQg==\r"), func(p []byte) bool {
		down = append(down, p...)
		return true
	})
	if !readAny || err != nil || string(down) != "AAB" {
		t.Fatalf("poll pull aliases: %q, %v", down, err)
	}
	for input, want := range map[string]string{
		" QQ==": "decode: illegal base64 data at input byte 0",
		"QQ":    "decode: illegal base64 data at input byte 0",
		"QUI":   "decode: illegal base64 data at input byte 0",
		"QU==A": "decode: illegal base64 data at input byte 4",
		"QQ=A":  "decode: illegal base64 data at input byte 2",
	} {
		if _, err := readPollPull(strings.NewReader(input), func([]byte) bool { return true }); fmt.Sprint(err) != want {
			t.Errorf("%q: %v", input, err)
		}
	}
	if _, err := readPollPull(strings.NewReader(strings.Repeat("\r", 65536)), func([]byte) bool { return true }); fmt.Sprint(err) != "bufio.Scanner: token too long" {
		t.Errorf("oversized line: %v", err)
	}

	for input, want := range map[string]uint64{"1": 1, " 0001 ": 1, "18446744073709551615": ^uint64(0)} {
		got, err := parseUploadSequence(url.Values{"seq": {input}})
		if got != want || err != nil {
			t.Errorf("sequence %q: %d, %v", input, got, err)
		}
	}
	for _, input := range []string{"", "0", "+1", "-1", "١", "18446744073709551616"} {
		if _, err := parseUploadSequence(url.Values{"seq": {input}}); err == nil {
			t.Errorf("accepted invalid sequence %q", input)
		}
	}
	if got := uploadURL("/root/api/v1/upload?token=abc&x=a%20b", 42); got != "/root/api/v1/upload?seq=42&token=abc&x=a%20b" {
		t.Fatal(got)
	}
	if got := uploadURL("/root/api/v1/upload", 42); got != "/root/api/v1/upload?seq=42&" {
		t.Fatal(got)
	}
}

func TestMahoroPinnedSplitUploadBody(t *testing.T) {
	for _, tc := range []struct {
		transfer, length, wire, decoded, remainder, err string
	}{
		{"", "3", "abcDE", "abc", "DE", ""},
		{"", "4", "abc", "abc", "", ""},
		{"", "+2", "abc", "ab", "c", ""},
		{"", "-1", "abc", "", "abc", "invalid content-length"},
		{"", "", "abc", "abc", "", ""},
		{"gzip, CHUNKED", "bad", "1;x=y\r\na\r\n2\t\r\nbc\r\n0\r\nX-Test: yes\r\n\r\n", "abc", "X-Test: yes\r\n\r\n", ""},
		{"chunked", "", "1\nx\r\n0\r\n\r\n", "", "x\r\n0\r\n\r\n", "chunked line ends with bare LF"},
		{"chunked", "", "1\r\tx\r\nx\r\n0\r\n\r\n", "", "x\r\n0\r\n\r\n", "invalid CR in chunked line"},
		{"chunked", "", "1\r\nx00\r\n", "x", "\r\n", "malformed chunked encoding"},
		{"chunked", "", "2\r\nx", "x", "", "unexpected EOF"},
	} {
		req := tunnelRequest{
			br: bufio.NewReader(strings.NewReader(tc.wire)), transferEncoding: tc.transfer, contentLength: tc.length,
		}
		body, _, err := req.body()
		var got []byte
		if err == nil {
			got, err = io.ReadAll(body)
		}
		remainder, _ := io.ReadAll(req.br)
		actual := ""
		if err != nil {
			actual = err.Error()
		}
		if string(got) != tc.decoded || string(remainder) != tc.remainder || actual != tc.err {
			t.Errorf("body %q: %q, remainder %q, %v", tc.wire, got, remainder, err)
		}
	}

	if data, err := streamCodec.readUpload(bytes.NewReader(make([]byte, maxUploadBytes+1)), -1); len(data) != maxUploadBytes+1 || err != errUploadTooLarge {
		t.Fatalf("stream limit: %d, %v", len(data), err)
	} else {
		_ = pool.Put(data)
	}
	content := append(bytes.Repeat([]byte{' '}, maxUploadBytes), '!')
	if data, err := pollCodec.readUpload(bytes.NewReader(content), int64(len(content))); len(data) != 0 || err != nil {
		t.Fatalf("poll limit: %d, %v", len(data), err)
	} else {
		_ = pool.Put(data)
	}
}
