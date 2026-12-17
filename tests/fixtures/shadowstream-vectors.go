// Records byte-exact fingerprints for the pinned Go stream and packet codecs.
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
)

var password = []byte{0, 0x84, 0x54, 0xff, 0, 0x5e}
var writes = []int{0, 1, 15, 16, 17, 63, 64, 65, 2047, 2048, 16385}

func pattern(n, seed int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*67 + seed)
	}
	return data
}

func streamVector(method string, cipher shadowstream.Cipher, iv []byte) {
	var plain, wire bytes.Buffer
	wire.Write(iv)
	w := shadowstream.NewWriter(&wire, cipher.Encrypter(iv))
	for seed, length := range writes {
		data := pattern(length, seed)
		plain.Write(data)
		if n, err := w.Write(data); n != len(data) || err != nil {
			panic("unable to write Go stream vector")
		}
	}
	var copied bytes.Buffer
	shadowstream.NewWriter(&copied, cipher.Encrypter(iv)).ReadFrom(bytes.NewReader(plain.Bytes()))
	ciphertext := wire.Bytes()[len(iv):]
	if !bytes.Equal(copied.Bytes(), ciphertext) {
		panic("Go stream Write and ReadFrom produced different bytes")
	}
	var decrypted bytes.Buffer
	shadowstream.NewReader(bytes.NewReader(ciphertext), cipher.Decrypter(iv)).WriteTo(&decrypted)
	if !bytes.Equal(decrypted.Bytes(), plain.Bytes()) {
		panic("Go stream vector did not decrypt")
	}
	fmt.Printf("stream %s %x %x %x\n", method, password, iv, sha256.Sum256(wire.Bytes()))
}

func datagramVectors(method string, cipher shadowstream.Cipher, iv []byte) {
	for _, size := range []int{0, 1, 7, 19, 255, 2048} {
		plain := pattern(size, 91)
		wire := append(bytes.Clone(iv), plain...)
		cipher.Encrypter(iv).XORKeyStream(wire[len(iv):], wire[len(iv):])
		fingerprint := sha256.Sum256(wire)
		recovered, err := shadowstream.UnpackInplace(wire, cipher)
		if err != nil || !bytes.Equal(recovered, plain) {
			panic("Go datagram vector did not decrypt")
		}
		fmt.Printf("datagram %s %x %x %d %x\n", method, password, iv, size, fingerprint)
	}
}

func main() {
	for _, method := range core.ListCipher() {
		if strings.HasPrefix(method, "AEAD_") {
			continue
		}
		cipher, err := core.PickCipher(method, nil, string(password))
		if err != nil {
			panic(err)
		}
		stream := cipher.(*core.StreamCipher)
		iv := pattern(stream.IVSize(), 193)
		streamVector(method, stream, iv)
		datagramVectors(method, stream, pattern(stream.IVSize(), 47))
	}
}
