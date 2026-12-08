// Generates deterministic QUIC Initials for the loopback sniffing parity test.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
)

const (
	v1      = uint32(1)
	v2      = uint32(0x6b3343cf)
	draft29 = uint32(0xff00001d)
)

func expand(secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len(label)+6))
	info = append(info, []byte("tls13 "+label)...)
	info = append(info, 0)
	result, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return result
}

func packet(version uint32, dcid, keyDCID string, number uint64, payload []byte) []byte {
	first, label := byte(0xc0), "quic"
	salt := "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
	switch version {
	case v2:
		first, label = 0xd0, "quicv2"
		salt = "0dede3def700a6db819381be6e269dcbf9bd2ed9"
	case draft29:
		salt = "afbfec289993d24c9e9786f19c6111e04390a899"
	}
	saltBytes, err := hex.DecodeString(salt)
	if err != nil {
		panic(err)
	}
	secret, err := hkdf.Extract(sha256.New, []byte(keyDCID), saltBytes)
	if err != nil {
		panic(err)
	}
	client := expand(secret, "client in", 32)
	block, err := aes.NewCipher(expand(client, label+" key", 16))
	if err != nil {
		panic(err)
	}
	protector, err := aes.NewCipher(expand(client, label+" hp", 16))
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := expand(client, label+" iv", 12)
	for i := range 8 {
		nonce[11-i] ^= byte(number >> (8 * i))
	}
	header := binary.BigEndian.AppendUint32([]byte{first}, version)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0, 0) // no source connection ID or token
	header = varint(header, 1+len(payload)+gcm.Overhead())
	pnOffset := len(header)
	header = append(header, byte(number))
	packet := append(append([]byte{}, header...), gcm.Seal(nil, nonce, payload, header)...)
	var mask [16]byte
	protector.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0xf
	packet[pnOffset] ^= mask[1]
	return packet
}

func varint(dst []byte, n int) []byte {
	if n < 64 {
		return append(dst, byte(n))
	}
	if n < 1<<14 {
		return binary.BigEndian.AppendUint16(dst, 0x4000|uint16(n))
	}
	return binary.BigEndian.AppendUint32(dst, 0x80000000|uint32(n))
}

func crypto(offset int, data []byte) []byte {
	payload := varint([]byte{6}, offset)
	payload = varint(payload, len(data))
	return append(payload, data...)
}

func initial(version uint32, dcid, keyDCID string, pn uint64, frames []byte) []byte {
	// PADDING keeps the header-protection sample available, even for tiny fragments.
	payload := append(append([]byte{}, frames...), make([]byte, 24)...)
	return packet(version, dcid, keyDCID, pn, payload)
}

func main() {
	// The client hello body is passed from the test's TLS implementation.
	hello, err := hex.DecodeString(os.Args[1])
	if err != nil {
		panic(err)
	}
	const old, retry, changed = "firstcid", "retrycid", "latercid"
	head := crypto(0, hello[:22])
	tail := crypto(22, hello[22:])
	split := [][]byte{initial(v1, old, old, 1, head), initial(v1, old, old, 2, tail)}
	unverified := append([]byte{}, split[0]...)
	unverified[len(unverified)-1] ^= 1
	ackECN := []byte{3, 1, 0, 1, 0, 0, 0, 0, 0, 0}
	handshake := append(binary.BigEndian.AppendUint32([]byte{0xe0}, v1), 8)
	handshake = append(handshake, old...)
	handshake = append(handshake, 0, 4, 0, 0, 0, 0)
	retryPacket := append(binary.BigEndian.AppendUint32([]byte{0xf0}, v1), 8)
	retryPacket = append(retryPacket, retry...)
	retryPacket = append(retryPacket, 0)
	retryPacket = append(retryPacket, make([]byte, 16)...)
	packets := map[string][][]byte{
		"v1":         {initial(v1, old, old, 1, crypto(0, hello))},
		"v2":         {initial(v2, old, old, 1, crypto(0, hello))},
		"draft29":    {initial(draft29, old, old, 1, crypto(0, hello))},
		"split":      split,
		"reordered":  {split[1], split[1], split[0]},
		"coalesced":  {append(append(append([]byte{}, split[1]...), handshake...), split[0]...)},
		"unverified": {unverified, split[0], split[1]},
		"ack-ecn":    {initial(v1, old, old, 1, append(ackECN, crypto(0, hello)...))},
		"incomplete": {split[0]},
		"bad-crypto": {initial(v1, old, old, 1, crypto(65536, []byte{1}))},
		"retry": {
			initial(v1, old, old, 126, head),
			initial(v1, old, old, 250, head),
			retryPacket,
			initial(v1, retry, retry, 256, head),
			initial(v1, old, old, 249, head),
			initial(v1, changed, retry, 257, tail),
		},
	}
	if err := json.NewEncoder(os.Stdout).Encode(packets); err != nil {
		panic(err)
	}
}
