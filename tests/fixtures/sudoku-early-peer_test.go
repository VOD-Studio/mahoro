// Overlay this file into the pinned Go transport/sudoku package.
package sudoku

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/sudoku/crypto"
	sudokuobfs "github.com/metacubex/mihomo/transport/sudoku/obfs/sudoku"
)

var earlyParityKey = "02" + strings.Repeat("00", 31)

type earlyParityScenario struct {
	aead, mode string
	pure       bool
	patterns   []string
}

var earlyParityScenarios = []earlyParityScenario{
	{"none", "prefer_ascii", true, nil},
	{"aes-128-gcm", "up_ascii_down_entropy", false, []string{"xpxvvpvv", "vxpvxvvp"}},
	{"chacha20-poly1305", "up_entropy_down_ascii", true, []string{"xpxvvpvv", "vxpvxvvp"}},
}

func (p earlyParityScenario) config() EarlyCodecConfig {
	return EarlyCodecConfig{
		PSK: ClientAEADSeed(earlyParityKey), AEAD: p.aead,
		EnablePureDownlink: p.pure, PaddingMin: 3, PaddingMax: 7,
	}
}

func (p earlyParityScenario) client(t *testing.T) *EarlyClientState {
	t.Helper()
	tables, err := NewClientTablesWithCustomPatterns(ClientAEADSeed(earlyParityKey), p.mode, "", p.patterns)
	if err != nil {
		t.Fatal(err)
	}
	table := tables[len(tables)-1]
	early, err := NewEarlyClientState(
		p.config(), table, table.Hint(), len(tables) > 1, kipUserHashFromKey(earlyParityKey), KIPFeatAll,
	)
	if err != nil {
		t.Fatal(err)
	}
	return early
}

func (p earlyParityScenario) serverTables(t *testing.T) []*sudokuobfs.Table {
	t.Helper()
	tables, err := NewServerTablesWithCustomPatterns(ServerAEADSeed(earlyParityKey), p.mode, "", p.patterns)
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

func TestMahoroPinnedEarlyBaseline(t *testing.T) {
	for _, scenario := range earlyParityScenarios {
		t.Run(scenario.aead, func(t *testing.T) {
			client := scenario.client(t)
			if client.Ready() {
				t.Fatal("client marked ready before a response")
			}
			tables := scenario.serverTables(t)
			replay := &handshakeReplayProtector{}
			server, err := ProcessEarlyClientPayload(scenario.config(), tables, client.RequestPayload, replay.allow)
			if err != nil {
				t.Fatal(err)
			}
			if server.UserHash != KIPUserHashHexFromKey(earlyParityKey) || server.table.Hint() != client.table.Hint() {
				t.Fatalf("wrong user hash or selected table: %s %x", server.UserHash, server.table.Hint())
			}
			if _, err := ProcessEarlyClientPayload(scenario.config(), tables, client.RequestPayload, replay.allow); err == nil {
				t.Fatal("replayed client payload accepted")
			}
			if _, err := ProcessEarlyClientPayload(scenario.config(), tables, nil, replay.allow); err == nil || err.Error() != "empty early payload" {
				t.Fatalf("unexpected empty payload result: %v", err)
			}
			if err := client.ProcessResponse(nil); err == nil || client.Ready() {
				t.Fatalf("truncated response marked ready: %v", err)
			}
			other := scenario.client(t)
			otherServer, err := ProcessEarlyClientPayload(scenario.config(), tables, other.RequestPayload, replay.allow)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.ProcessResponse(otherServer.ResponsePayload); err == nil || err.Error() != "early handshake nonce mismatch" {
				t.Fatalf("unexpected wrong nonce response: %v", err)
			}
			if err := client.ProcessResponse(server.ResponsePayload); err != nil || !client.Ready() {
				t.Fatalf("valid response failed: %v", err)
			}
			if err := client.ProcessResponse(nil); err == nil || !client.Ready() {
				t.Fatalf("later malformed response discarded the accepted keys: %v", err)
			}
		})
	}
}

func TestMahoroPinnedEarlyRejectsSkewAndPreservesFirstError(t *testing.T) {
	scenario := earlyParityScenarios[1]
	client := scenario.client(t)
	tables := scenario.serverTables(t)
	cfg := scenario.config()
	replay := &handshakeReplayProtector{}
	const invalidHint = 0xed12
	var public [kipHelloPubSize]byte
	copy(public[:], client.ephemeral.PublicKey().Bytes())
	hello := newKIPClientHello(
		kipUserHashFromKey(earlyParityKey), client.nonce, public, KIPFeatAll, invalidHint, true,
	)
	makeRequest := func() []byte {
		mem := newEarlyMemoryConn(nil)
		c2s, s2c := derivePSKDirectionalBases(cfg.PSK)
		wire, err := crypto.NewRecordConn(buildEarlyClientObfsConn(mem, cfg, tables[0]), cfg.AEAD, c2s, s2c)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteKIPMessage(wire, KIPTypeClientHello, hello.EncodePayload()); err != nil {
			t.Fatal(err)
		}
		return mem.Written()
	}
	hello.Timestamp = time.Now().Add(-120 * time.Second)
	if _, err := ProcessEarlyClientPayload(cfg, tables, makeRequest(), replay.allow); err == nil || err.Error() != "time skew/replay" {
		t.Fatalf("unexpected stale hello: %v", err)
	}
	hello.Timestamp = time.Now()
	payload := makeRequest()
	want := fmt.Sprintf("resolve table hint failed: unknown table hint: %d", invalidHint)
	if _, err := ProcessEarlyClientPayload(cfg, tables, payload, replay.allow); err == nil || err.Error() != want {
		t.Fatalf("unexpected first error: %v", err)
	}
	if _, err := ProcessEarlyClientPayload(cfg, tables, payload, replay.allow); err == nil || err.Error() != "replay detected" {
		t.Fatalf("unexpected replay after unknown table hint: %v", err)
	}
}

func earlyParityInput(t *testing.T) []byte {
	t.Helper()
	text, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestMahoroInteropEarlySudokuPeer(t *testing.T) {
	var p earlyParityScenario
	for _, scenario := range earlyParityScenarios {
		if scenario.aead == os.Getenv("MAHORO_SUDOKU_EARLY_AEAD") {
			p = scenario
			break
		}
	}
	if p.aead == "" {
		t.Skip("start with MAHORO_SUDOKU_EARLY_AEAD to enable wire interoperability")
	}
	switch os.Getenv("MAHORO_SUDOKU_EARLY_SIDE") {
	case "client":
		s := p.client(t)
		fmt.Printf("EARLY %x\n", s.RequestPayload)
		if err := s.ProcessResponse(earlyParityInput(t)); err != nil {
			t.Fatal(err)
		}
		raw, err := net.DialTimeout("tcp4", os.Getenv("MAHORO_SUDOKU_EARLY_ADDR"), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		wire, err := s.WrapConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wire.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, len("response"))
		if _, err := io.ReadFull(wire, response); err != nil || string(response) != "response" {
			t.Fatalf("response %q: %v", response, err)
		}
	case "server":
		replay := &handshakeReplayProtector{}
		s, err := ProcessEarlyClientPayload(p.config(), p.serverTables(t), earlyParityInput(t), replay.allow)
		if err != nil {
			t.Fatal(err)
		}
		if s.UserHash != KIPUserHashHexFromKey(earlyParityKey) {
			t.Fatalf("wrong user hash: %s", s.UserHash)
		}
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("EARLY %x %s\n", s.ResponsePayload, listener.Addr())
		raw, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		wire, err := s.WrapConn(raw)
		if err != nil {
			t.Fatal(err)
		}
		request := make([]byte, len("request"))
		if _, err := io.ReadFull(wire, request); err != nil || string(request) != "request" {
			t.Fatalf("request %q: %v", request, err)
		}
		if _, err := wire.Write([]byte("response")); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("invalid MAHORO_SUDOKU_EARLY_SIDE")
	}
}
