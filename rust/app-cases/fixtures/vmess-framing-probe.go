// Observes the handshake type and framing options on a loopback VMess relay.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/gofrs/uuid/v5"
	vmess "github.com/metacubex/sing-vmess"
)

func open(key []byte, aad, nonce, sealed []byte, keyLabel, nonceLabel string) ([]byte, error) {
	block, err := aes.NewCipher(vmess.KDF(key, keyLabel, aad, nonce)[:16])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := vmess.KDF(key, nonceLabel, aad, nonce)[:12]
	return aead.Open(nil, iv, sealed, aad)
}

func inspectAEAD(front net.Conn, key []byte, id []byte) ([]byte, []byte, error) {
	const tag = 16
	prefix := make([]byte, 16+2+tag+8)
	copy(prefix, id)
	if _, err := io.ReadFull(front, prefix[16:]); err != nil {
		return nil, nil, err
	}
	authID, encryptedLen, nonce := prefix[:16], prefix[16:34], prefix[34:]
	size, err := open(
		key, authID, nonce, encryptedLen,
		vmess.KDFSaltConstVMessHeaderPayloadLengthAEADKey,
		vmess.KDFSaltConstVMessHeaderPayloadLengthAEADIV,
	)
	if err != nil {
		return nil, nil, err
	}
	payload := make([]byte, int(binary.BigEndian.Uint16(size))+tag)
	if _, err := io.ReadFull(front, payload); err != nil {
		return nil, nil, err
	}
	header, err := open(
		key, authID, nonce, payload,
		vmess.KDFSaltConstVMessHeaderPayloadAEADKey,
		vmess.KDFSaltConstVMessHeaderPayloadAEADIV,
	)
	if err != nil {
		return nil, nil, err
	}
	if len(header) < 38 {
		return nil, nil, fmt.Errorf("short VMess request header")
	}
	return header, append(prefix, payload...), nil
}

func legacyTime(id []byte, alterID uuid.UUID) (int64, bool) {
	now := time.Now().Unix()
	mac := hmac.New(md5.New, alterID[:])
	for t := now - 120; t <= now+120; t++ {
		mac.Reset()
		mac.Write(binary.BigEndian.AppendUint64(nil, uint64(t)))
		if hmac.Equal(mac.Sum(nil), id) {
			return t, true
		}
	}
	return 0, false
}

func inspectLegacy(front net.Conn, key, id []byte, timestamp int64) ([]byte, []byte, error) {
	iv := md5.Sum(bytes.Repeat(binary.BigEndian.AppendUint64(nil, uint64(timestamp)), 4))
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	var wire bytes.Buffer
	wire.Write(id)
	reader := &cipher.StreamReader{S: cipher.NewCFBDecrypter(block, iv[:]), R: io.TeeReader(front, &wire)}
	header := make([]byte, 38)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, nil, err
	}
	if header[37] != vmess.CommandMux {
		if _, err := vmess.AddressSerializer.ReadAddrPort(reader); err != nil {
			return nil, nil, err
		}
	}
	if _, err := io.CopyN(io.Discard, reader, int64(header[35]>>4)+4); err != nil {
		return nil, nil, err
	}
	return header, wire.Bytes(), nil
}

func forward(front *net.TCPConn, upstream *net.TCPAddr, key []byte, alterID uuid.UUID) {
	defer front.Close()
	front.SetReadDeadline(time.Now().Add(5 * time.Second))
	var id [16]byte
	if _, err := io.ReadFull(front, id[:]); err != nil {
		log.Print(err)
		return
	}
	timestamp, legacy := legacyTime(id[:], alterID)
	var header, wire []byte
	var err error
	if legacy {
		header, wire, err = inspectLegacy(front, key, id[:], timestamp)
	} else {
		header, wire, err = inspectAEAD(front, key, id[:])
	}
	if err != nil {
		log.Print(err)
		return
	}
	front.SetReadDeadline(time.Time{})

	back, err := net.DialTCP("tcp4", nil, upstream)
	if err != nil {
		log.Print(err)
		return
	}
	defer back.Close()
	if _, err := back.Write(wire); err != nil {
		log.Print(err)
		return
	}
	fmt.Printf("%d %d %d %t\n", header[34], header[35]&15, header[37], legacy)
	done := make(chan struct{})
	go func() {
		io.Copy(back, front)
		back.CloseWrite()
		close(done)
	}()
	io.Copy(front, back)
	front.CloseWrite()
	<-done
}

func main() {
	user, err := uuid.FromString(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	key := vmess.Key(user)
	alterID := vmess.AlterId(user)
	upstream, err := net.ResolveTCPAddr("tcp4", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	for {
		front, err := listener.AcceptTCP()
		if err != nil {
			log.Fatal(err)
		}
		go forward(front, upstream, key[:], alterID)
	}
}
