// Local interoperability peer for the pinned mihomo SSR client protocol.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"os"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/ssr/protocol"
)

func handshake(conn net.Conn, iv, key, target []byte) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n < 29 || n > 8192 {
		return nil, fmt.Errorf("unexpected auth frame size %d", n)
	}
	frame := make([]byte, n)
	copy(frame, length[:])
	if _, err := io.ReadFull(conn, frame[2:]); err != nil {
		return nil, err
	}
	crc := crc32.NewIEEE()
	crc.Write(length[:])
	crc.Write([]byte("auth_sha1_v4"))
	crc.Write(key)
	if crc.Sum32() != binary.LittleEndian.Uint32(frame[2:6]) {
		return nil, fmt.Errorf("auth checksum mismatch")
	}
	mac := hmac.New(sha1.New, append(bytes.Clone(iv), key...))
	mac.Write(frame[:n-10])
	if !hmac.Equal(frame[n-10:], mac.Sum(nil)[:10]) {
		return nil, fmt.Errorf("auth tag mismatch")
	}
	pad := int(frame[6])
	if pad == 255 {
		pad = int(binary.BigEndian.Uint16(frame[7:9]))
	}
	start := 6 + pad
	if pad == 0 || start+12+len(target) != n-10 || !bytes.Equal(frame[start+12:n-10], target) {
		return nil, fmt.Errorf("unexpected auth metadata or destination")
	}
	return frame[start : start+12], nil
}

func echo(conn net.Conn, cipher core.Cipher, key, target []byte) error {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	encrypted := cipher.StreamConn(conn)
	var iv []byte
	if stream, ok := encrypted.(*shadowstream.Conn); ok {
		var err error
		iv, err = stream.ObtainReadIV()
		if err != nil {
			return err
		}
	}
	ids, err := handshake(encrypted, iv, key, target)
	if err != nil {
		return err
	}
	codec, err := protocol.PickProtocol("auth_sha1_v4", &protocol.Base{Key: key})
	if err != nil {
		return err
	}
	var framed bytes.Buffer
	codec.Encode(&framed, nil)
	framed.Reset()
	if err := codec.Encode(&framed, ids); err != nil {
		return err
	}
	wire := framed.Bytes()
	for _, part := range [][]byte{wire[:2], wire[2:5], wire[5:]} {
		if _, err := encrypted.Write(part); err != nil {
			return err
		}
		time.Sleep(time.Millisecond)
	}
	stream := &protocol.Conn{Conn: encrypted, Protocol: codec}
	_, err = io.Copy(stream, stream)
	return err
}

func udpEcho(conn net.PacketConn, target []byte) {
	packet := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(packet)
		if err != nil {
			return
		}
		if bytes.HasPrefix(packet[:n], target) {
			if _, err := conn.WriteTo(packet[:n], addr); err != nil {
				log.Println(err)
			}
		}
	}
}

func main() {
	cipher, err := core.PickCipher(os.Args[1], nil, os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	key := core.Kdf(os.Args[2], 16)
	if stream, ok := cipher.(*core.StreamCipher); ok {
		key = stream.Key
	}
	target := socks5.ParseAddr(os.Args[3])
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	go udpEcho(cipher.PacketConn(N.NewEnhancePacketConn(udp)), target)
	fmt.Println(tcp.Addr().(*net.TCPAddr).Port)
	for {
		conn, err := tcp.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			if err := echo(conn, cipher, key, target); err != nil {
				log.Println(err)
			}
		}()
	}
}
