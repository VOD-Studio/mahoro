// Observes the framing option byte on a loopback VMess AEAD relay.
package main

import (
	"crypto/aes"
	"crypto/cipher"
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

func inspect(front net.Conn, key []byte) ([]byte, []byte, error) {
	const tag = 16
	prefix := make([]byte, 16+2+tag+8)
	if _, err := io.ReadFull(front, prefix); err != nil {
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

func forward(front *net.TCPConn, upstream *net.TCPAddr, key []byte) {
	defer front.Close()
	front.SetReadDeadline(time.Now().Add(5 * time.Second))
	header, wire, err := inspect(front, key)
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
	fmt.Printf("%d %d %d\n", header[34], header[35]&15, header[37])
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
		go forward(front, upstream, key[:])
	}
}
