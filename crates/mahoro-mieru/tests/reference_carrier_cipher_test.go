// Added to an isolated copy of the pinned Mieru cipher package for this test.
package cipher

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func TestMahoroMieruTCPCipherVectors(t *testing.T) {
	const username = "loopback-user"
	password := HashPassword([]byte("fixture-password"), []byte(username))
	before := time.Unix(1_800_000_059, 999_999_999)
	after := time.Unix(1_800_000_060, 0)
	for i, now := range []time.Time{before, after} {
		blocks, err := newBlockCipherList(password, now)
		if err != nil {
			t.Fatal(err)
		}
		for epoch, block := range blocks {
			block.SetBlockContext(BlockContext{UserName: username})
			nonce := mahoroCarrierFixtureNonce(block, byte(1+i*len(blocks)+epoch))
			wire := mahoroFixtureClientRecords(t, block, nonce, uint32(now.Unix()/60))
			fmt.Printf("TCP_CIPHER %d-%d %x\n", i, epoch, wire)
		}
	}

	blocks, err := newBlockCipherList(password, after)
	if err != nil {
		t.Fatal(err)
	}
	block := blocks[0]
	block.SetBlockContext(BlockContext{UserName: username})
	nonce := mahoroCarrierFixtureNonce(block, 7)
	wire := mahoroFixtureServerRecords(t, block, nonce, uint32(after.Unix()/60))
	fmt.Printf("TCP_CIPHER reply-previous %x\n", wire)
}

func mahoroCarrierFixtureNonce(block *aeadBlockCipher, fixture byte) []byte {
	nonce := make([]byte, DefaultNonceSize)
	for i := range nonce {
		nonce[i] = byte(i) + fixture
	}
	return block.addUserHintToNonce(nonce)
}

func mahoroFixtureClientRecords(t *testing.T, block *aeadBlockCipher, nonce []byte, minute uint32) []byte {
	t.Helper()
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90}
	first := mahoroFixtureControl(2, minute, 0, uint16(len(request)), 3)
	wire := mahoroFirstCipherRecord(t, block, nonce, first)
	wire = mahoroAppendCipherPart(t, block, wire, request)
	wire = append(wire, "one"...)
	wire = mahoroAppendCipherPart(t, block, wire, mahoroFixtureControl(4, minute, 1, 0, 5))
	return append(wire, "close"...)
}

func mahoroFixtureServerRecords(t *testing.T, block *aeadBlockCipher, nonce []byte, minute uint32) []byte {
	t.Helper()
	wire := mahoroFirstCipherRecord(t, block, nonce, mahoroFixtureControl(3, minute, 0, 0, 0))
	data := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	header := mahoroFixtureHeader(7, minute, 1)
	binary.BigEndian.PutUint32(header[14:18], 1)
	binary.BigEndian.PutUint16(header[18:20], 4096)
	header[21] = 3
	binary.BigEndian.PutUint16(header[22:24], uint16(len(data)))
	header[24] = 4
	wire = mahoroAppendCipherPart(t, block, wire, header)
	wire = append(wire, "pre"...)
	wire = mahoroAppendCipherPart(t, block, wire, data)
	return append(wire, "post"...)
}

func mahoroFirstCipherRecord(t *testing.T, block *aeadBlockCipher, nonce, header []byte) []byte {
	t.Helper()
	wire := make([]byte, len(nonce)+len(header)+block.Overhead())
	copy(wire, nonce)
	// The fixture fixes only the initial nonce; subsequent Encrypt calls
	// use the pinned cipher's stateful implicit counter.
	if err := block.EncryptWithNonce(wire[:len(nonce)], nonce, header); err != nil {
		t.Fatal(err)
	}
	block.SetImplicitNonceMode(true)
	block.implicitNonce = append([]byte(nil), nonce...)
	return wire
}

func mahoroAppendCipherPart(t *testing.T, block *aeadBlockCipher, wire, plaintext []byte) []byte {
	t.Helper()
	at := len(wire)
	wire = append(wire, make([]byte, len(plaintext)+block.Overhead())...)
	if err := block.Encrypt(wire[at:at], plaintext); err != nil {
		t.Fatal(err)
	}
	return wire
}

func mahoroFixtureHeader(protocol byte, minute, seq uint32) []byte {
	header := make([]byte, 32)
	header[0] = protocol
	binary.BigEndian.PutUint32(header[2:6], minute)
	binary.BigEndian.PutUint32(header[6:10], 0x4a61c392)
	binary.BigEndian.PutUint32(header[10:14], seq)
	return header
}

func mahoroFixtureControl(protocol byte, minute, seq uint32, size uint16, suffix byte) []byte {
	header := mahoroFixtureHeader(protocol, minute, seq)
	binary.BigEndian.PutUint16(header[15:17], size)
	header[17] = suffix
	return header
}
