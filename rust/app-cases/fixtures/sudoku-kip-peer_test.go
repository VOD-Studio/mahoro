// Overlay this file into the pinned reference's transport/sudoku package.
// It exercises KIP directly over the record layer, before obfuscation.
package sudoku

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/sudoku/crypto"
)

const mahoroKIPKey = "0200000000000000000000000000000000000000000000000000000000000000"

func TestMahoroKIPPeer(t *testing.T) {
	side, addr, method := os.Getenv("MAHORO_KIP_SIDE"), os.Getenv("MAHORO_KIP_ADDR"), os.Getenv("MAHORO_KIP_METHOD")
	if side == "" {
		t.Skip("run using Mahoro's pinned KIP peer test")
	}
	var conn net.Conn
	var err error
	switch side {
	case "server":
		listener, listenErr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		defer listener.Close()
		if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("LISTEN %s\n", listener.Addr())
		conn, err = listener.Accept()
	case "client":
		conn, err = net.DialTimeout("tcp4", addr, 5*time.Second)
	default:
		t.Fatalf("bad side %q", side)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	seed := ClientAEADSeed(mahoroKIPKey)
	c2s, s2c := derivePSKDirectionalBases(seed)
	if side == "client" {
		rc, err := crypto.NewRecordConn(conn, method, c2s, s2c)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := kipHandshakeClient(rc, seed, kipUserHashFromKey(mahoroKIPKey), ^uint32(0), 0x1234, true)
		if err != nil || selected != KIPFeatAll {
			t.Fatalf("KIP handshake selected %x: %v", selected, err)
		}
		if err := WriteKIPMessage(rc, KIPTypeOpenTCP, []byte("request")); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 8)
		if _, err := io.ReadFull(rc, reply); err != nil || string(reply) != "response" {
			t.Fatalf("rekeyed reply %q: %v", reply, err)
		}
		return
	}

	rc, err := crypto.NewRecordConn(conn, method, s2c, c2s)
	if err != nil {
		t.Fatal(err)
	}
	if err := mahoroKIPServer(rc, seed); err != nil {
		t.Fatal(err)
	}
	msg, err := ReadKIPMessage(rc)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Type != KIPTypeOpenTCP || string(msg.Payload) != "request" {
		t.Fatalf("rekeyed request: %+v", msg)
	}
	if _, err := rc.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
}

func mahoroKIPServer(rc *crypto.RecordConn, seed string) error {
	msg, err := ReadKIPMessage(rc)
	if err != nil {
		return err
	}
	if msg.Type != KIPTypeClientHello {
		return fmt.Errorf("unexpected message %x", msg.Type)
	}
	hello, err := DecodeKIPClientHelloPayload(msg.Payload)
	if err != nil {
		return err
	}
	if hello.UserHash != kipUserHashFromKey(mahoroKIPKey) || !hello.HasTableHint || hello.TableHint != 0x1234 {
		return fmt.Errorf("wrong user or table: %+v", hello)
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	shared, err := x25519SharedSecret(ephemeral, hello.ClientPub[:])
	if err != nil {
		return err
	}
	c2s, s2c, err := deriveSessionDirectionalBases(seed, shared, hello.Nonce)
	if err != nil {
		return err
	}
	response := KIPServerHello{Nonce: hello.Nonce, SelectedFeats: hello.Features & KIPFeatAll}
	copy(response.ServerPub[:], ephemeral.PublicKey().Bytes())
	if err := WriteKIPMessage(rc, KIPTypeServerHello, response.EncodePayload()); err != nil {
		return err
	}
	return rc.Rekey(s2c, c2s)
}
