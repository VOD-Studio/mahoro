package encryption

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/metacubex/blake3"
)

func TestMahoroVlessEncryptionWireProbe(t *testing.T) {
	// 1. BLAKE3 DeriveKey with raw binary (non-UTF-8) contexts of varying lengths,
	// including multi-chunk (>1024 bytes) and nonce-rollover size (8213 bytes).
	for _, ctxLen := range []int{0, 1, 16, 32, 63, 64, 65, 1023, 1024, 1025, 1120, 1216, 2048, 8213} {
		ctx := make([]byte, ctxLen)
		for i := range ctx {
			ctx[i] = byte((i*73 + 0x80) & 0xff)
		}
		keyMat := make([]byte, 96)
		for i := range keyMat {
			keyMat[i] = byte((i*37 + 0xfe) & 0xff)
		}
		out := make([]byte, 32)
		blake3.DeriveKey(out, string(ctx), keyMat)
		fmt.Printf("VLESSENC|KDF|%d|%s\n", ctxLen, hex.EncodeToString(out))
	}

	// 2. NewCTR keystream across multiple AES blocks and counter wraparound.
	ctrKey := bytes.Repeat([]byte{0xab, 0xcd, 0xef, 0x01}, 24)
	for _, iv := range [][]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff},
	} {
		buf := make([]byte, 96)
		NewCTR(ctrKey, iv).XORKeyStream(buf, buf)
		fmt.Printf("VLESSENC|CTR|%s|%s\n", hex.EncodeToString(iv), hex.EncodeToString(buf))
	}

	// 3. AEAD (AES-256-GCM and ChaCha20-Poly1305) Seal with auto-nonce, MaxNonce, and rekey at MaxNonce.
	aeadCtx := []byte{0x80, 0x81, 0xff, 0xfe, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
	aeadKey := make([]byte, 96)
	for i := range aeadKey {
		aeadKey[i] = byte(255 - i)
	}
	for _, useAES := range []bool{true, false} {
		mode := "chacha"
		if useAES {
			mode = "aes"
		}
		a := NewAEAD(aeadCtx, aeadKey, useAES)
		ct1 := a.Seal(nil, nil, []byte("hello-1"), []byte{23, 3, 3, 0, 23})
		ct2 := a.Seal(nil, nil, []byte("hello-2"), nil)
		ctMax := a.Seal(nil, MaxNonce, []byte("explicit-max"), nil)
		ct3 := a.Seal(nil, nil, []byte("hello-3"), nil)
		// Force nonce to MaxNonce and test rollover + rekeying
		copy(a.Nonce[:], MaxNonce)
		hdrAndData := make([]byte, 5+len("rollover")+16)
		EncodeHeader(hdrAndData, len("rollover")+16)
		a.Seal(hdrAndData[:5], nil, []byte("rollover"), hdrAndData[:5])
		rekeyed := NewAEAD(hdrAndData, aeadKey, useAES)
		ctAfter := rekeyed.Seal(nil, nil, []byte("after-rekey"), []byte{23, 3, 3, 0, 27})
		fmt.Printf("VLESSENC|AEAD|%s|%s|%s|%s|%s|%s|%s\n",
			mode,
			hex.EncodeToString(ct1),
			hex.EncodeToString(ct2),
			hex.EncodeToString(ctMax),
			hex.EncodeToString(ct3),
			hex.EncodeToString(hdrAndData),
			hex.EncodeToString(ctAfter),
		)
	}

	// 4. DecodeHeader boundary vectors
	for _, h := range [][5]byte{
		{23, 3, 3, 0, 16},
		{23, 3, 3, 0, 17},
		{23, 3, 3, 0x42, 0x68}, // 17000
		{23, 3, 3, 0x42, 0x69}, // 17001
		{22, 3, 3, 0, 100},
		{23, 3, 2, 0, 100},
		{23, 3, 3, 0, 0},
	} {
		l, err := DecodeHeader(h[:])
		ok := err == nil
		fmt.Printf("VLESSENC|HDR|%s|%d|%v\n", hex.EncodeToString(h[:]), l, ok)
	}

	// 5. XorConn chunked Write & chunked Read exact wire bytes
	{
		c1, c2 := net.Pipe()
		ivOut := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		ivIn := []byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
		wConn := NewXorConn(c1, NewCTR(aeadKey, ivOut), NewCTR(aeadKey, ivIn), 7, 0)
		// Build payload: 7-byte skipped prefix + valid TLS header (len=18) + 18 bytes +
		// non-TLS 5-byte header + valid TLS header (len=5) + 5 bytes
		plain := make([]byte, 0, 64)
		plain = append(plain, []byte("PREWRIT")...)
		plain = append(plain, 23, 3, 3, 0, 18)
		plain = append(plain, bytes.Repeat([]byte{0x55}, 18)...)
		plain = append(plain, 22, 3, 1, 0, 9) // non-23/3/3 -> skip=0
		plain = append(plain, 23, 3, 3, 0, 5) // <17 but still skip=5 in XorConn!
		plain = append(plain, []byte("ABCDE")...)

		wireCh := make(chan []byte, 1)
		go func() {
			buf := make([]byte, len(plain))
			read := 0
			for read < len(buf) {
				n, err := c2.Read(buf[read:])
				if err != nil {
					break
				}
				read += n
			}
			wireCh <- buf[:read]
			_ = c2.Close()
		}()

		// Write in weird fragmented splits across header boundaries
		for _, sz := range []int{3, 6, 2, 1, 19, 4, 2, 100} {
			if len(plain) == 0 {
				break
			}
			if sz > len(plain) {
				sz = len(plain)
			}
			chunk := append([]byte(nil), plain[:sz]...)
			if _, err := wConn.Write(chunk); err != nil {
				t.Fatal(err)
			}
			plain = plain[sz:]
		}
		_ = c1.Close()
		wire := <-wireCh
		fmt.Printf("VLESSENC|XOR|%s\n", hex.EncodeToString(wire))
	}

	// 6. Deterministic key generation (unclamped X25519 + ML-KEM-768 seed)
	xSeedB64 := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	xPriv, xPub, xHash, err := GenX25519(xSeedB64)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("VLESSENC|X25519|%s|%s|%s\n", xPriv, xPub, xHash)

	mlSeedRaw := make([]byte, 64)
	for i := range mlSeedRaw {
		mlSeedRaw[i] = byte(i + 1)
	}
	mlSeedB64 := strings.TrimRight(
		strings.NewReplacer("+", "-", "/", "_").Replace(
			"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA",
		), "=",
	)
	mlSeed, mlClient, mlHash, err := GenMLKEM768(mlSeedB64)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("VLESSENC|MLKEM|%s|%s|%s\n", mlSeed, mlClient, mlHash)

	// 7. NewClient / NewServer parsing and exact error diagnostics
	clientCases := []string{
		"",
		"none",
		"bogus",
		"mlkem768x25519plus.native.0rtt",
		"mlkem768x25519plus.badmode.0rtt." + xPub,
		"mlkem768x25519plus.native.2rtt." + xPub,
		"mlkem768x25519plus.native.0rtt.100-35-40",
		"mlkem768x25519plus.native.0rtt.not_valid_base64_key_value_here",
		"mlkem768x25519plus.native.0rtt.100-10-20." + xPub,
		"mlkem768x25519plus.native.0rtt.100-65554-65554." + xPub,
		"mlkem768x25519plus.native.0rtt.100-50." + xPub,
		"mlkem768x25519plus.native.0rtt." + xPub,
		"mlkem768x25519plus.xorpub.1rtt.100-100-1000." + mlClient,
		"mlkem768x25519plus.random.0rtt.100-111-1111.75-0-111.50-0-3333." + xPub + "." + mlClient,
	}
	for _, expr := range clientCases {
		inst, err := NewClient(expr)
		if err != nil {
			fmt.Printf("VLESSENC|CLIENT_ERR|%s|%s\n", expr, err.Error())
		} else if inst == nil {
			fmt.Printf("VLESSENC|CLIENT_NIL|%s\n", expr)
		} else {
			fmt.Printf("VLESSENC|CLIENT_OK|%s|xor=%d|sec=%d|relays=%d|lens=%d|gaps=%d\n",
				expr, inst.XorMode, inst.Seconds, inst.RelaysLength, len(inst.PaddingLens), len(inst.PaddingGaps))
		}
	}

	serverCases := []string{
		"",
		"none",
		"bogus",
		"mlkem768x25519plus.native.600s",
		"mlkem768x25519plus.badmode.600s." + xPriv,
		"mlkem768x25519plus.native.abcs." + xPriv,
		"mlkem768x25519plus.native.100-abcs." + xPriv,
		"mlkem768x25519plus.native.600ss." + xPriv,
		"mlkem768x25519plus.native.600s.100-35-40",
		"mlkem768x25519plus.native.600s.100-10-20." + xPriv,
		"mlkem768x25519plus.native.0s." + xPriv,
		"mlkem768x25519plus.xorpub.600." + mlSeed,
		"mlkem768x25519plus.random.100-600s.100-111-1111.75-0-111.50-0-3333." + xPriv + "." + mlSeed,
	}
	for _, expr := range serverCases {
		inst, err := NewServer(expr)
		if err != nil {
			fmt.Printf("VLESSENC|SERVER_ERR|%s|%s\n", expr, err.Error())
		} else if inst == nil {
			fmt.Printf("VLESSENC|SERVER_NIL|%s\n", expr)
		} else {
			fmt.Printf("VLESSENC|SERVER_OK|%s|xor=%d|from=%d|to=%d|relays=%d|lens=%d|gaps=%d\n",
				expr, inst.XorMode, inst.SecondsFrom, inst.SecondsTo, inst.RelaysLength, len(inst.PaddingLens), len(inst.PaddingGaps))
			_ = inst.Close()
		}
	}
}
