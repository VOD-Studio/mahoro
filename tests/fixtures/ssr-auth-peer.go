// Local interoperability peer for the pinned mihomo SSR client protocol.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/ssr/protocol"
	"github.com/metacubex/mihomo/transport/ssr/tools"
)

type aesAuth struct {
	userKey []byte
	userID  *uint32
	mac     func([]byte, []byte) []byte
	salt    string
}

func newAESAuth(name, param string, key []byte) *aesAuth {
	var mac func([]byte, []byte) []byte
	var digest func([]byte) []byte
	// Keep the digest and MAC selection independent of the implementation under test.
	switch name {
	case "auth_aes128_md5":
		mac = tools.HmacMD5
		digest = tools.MD5Sum
	case "auth_aes128_sha1":
		mac = tools.HmacSHA1
		digest = tools.SHA1Sum
	default:
		return nil
	}
	state := &aesAuth{userKey: key, mac: mac, salt: name}
	p := strings.SplitN(param, ":", 3)
	if len(p) > 1 {
		if value, err := strconv.ParseUint(p[0], 10, 32); err == nil {
			uid := uint32(value)
			state.userID = &uid
			state.userKey = digest([]byte(p[1]))
		}
	}
	return state
}

func (a *aesAuth) matchesUID(bytes []byte) bool {
	return a.userID == nil || *a.userID == binary.LittleEndian.Uint32(bytes)
}

func (a *aesAuth) handshake(conn net.Conn, iv, key, target []byte) ([]byte, error) {
	var header [31]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	macKey := append(bytes.Clone(iv), key...)
	if !hmac.Equal(a.mac(macKey, header[:1])[:6], header[1:7]) ||
		!hmac.Equal(a.mac(macKey, header[7:27])[:4], header[27:31]) ||
		!a.matchesUID(header[7:11]) {
		return nil, fmt.Errorf("auth AES header validation failed")
	}
	block, err := aes.NewCipher(core.Kdf(base64.StdEncoding.EncodeToString(a.userKey)+a.salt, 16))
	if err != nil {
		return nil, err
	}
	var metadata [16]byte
	block.Decrypt(metadata[:], header[11:27])
	n := int(binary.LittleEndian.Uint16(metadata[12:14]))
	pad := int(binary.LittleEndian.Uint16(metadata[14:16]))
	if n != len(header)+4+pad+len(target) || n > 8192 {
		return nil, fmt.Errorf("unexpected auth AES frame size %d", n)
	}
	frame := make([]byte, n)
	copy(frame, header[:])
	if _, err := io.ReadFull(conn, frame[len(header):]); err != nil {
		return nil, err
	}
	if !hmac.Equal(a.mac(a.userKey, frame[:n-4])[:4], frame[n-4:]) ||
		!bytes.Equal(frame[len(header)+pad:n-4], target) {
		return nil, fmt.Errorf("auth AES tag or destination mismatch")
	}
	return metadata[:12], nil
}

func sha1Handshake(conn net.Conn, iv, key, target []byte) ([]byte, error) {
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

func echo(conn net.Conn, cipher core.Cipher, name, param string, auth *aesAuth, chain *chainAuth, key, target []byte, overhead int) error {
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
	if name == "origin" {
		data := make([]byte, len(target))
		if _, err := io.ReadFull(encrypted, data); err != nil {
			return err
		}
		if !bytes.Equal(data, target) {
			return fmt.Errorf("unexpected origin destination")
		}
		_, err := io.Copy(encrypted, encrypted)
		return err
	}
	if chain != nil {
		return chain.echo(encrypted, iv, target)
	}
	handshake := sha1Handshake
	if auth != nil {
		handshake = auth.handshake
	}
	ids, err := handshake(encrypted, iv, key, target)
	if err != nil {
		return err
	}
	codec, err := protocol.PickProtocol(name, &protocol.Base{Key: key, Param: param, Overhead: overhead})
	if err != nil {
		return err
	}
	stream := codec.StreamConn(encrypted, iv).(*protocol.Conn)
	codec = stream.Protocol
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
	_, err = io.Copy(stream, stream)
	return err
}

func udpEcho(conn net.PacketConn, auth *aesAuth, chain *chainAuth, key, target []byte) {
	packet := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(packet)
		if err != nil {
			return
		}
		if chain != nil {
			reply, err := chain.replyPacket(packet[:n], target)
			if err != nil {
				log.Println(err)
				continue
			}
			if _, err := conn.WriteTo(reply, addr); err != nil {
				log.Println(err)
			}
			continue
		}
		if auth != nil {
			if n < 8 || !hmac.Equal(auth.mac(auth.userKey, packet[:n-4])[:4], packet[n-4:n]) ||
				!auth.matchesUID(packet[n-8:n-4]) {
				continue
			}
			n -= 8
			if !bytes.HasPrefix(packet[:n], target) {
				continue
			}
			copy(packet[n:n+4], auth.mac(key, packet[:n])[:4])
			n += 4
		}
		if bytes.HasPrefix(packet[:n], target) {
			if _, err := conn.WriteTo(packet[:n], addr); err != nil {
				log.Println(err)
			}
		}
	}
}

func acceptRandomHead(conn net.Conn) error {
	var header [103]byte
	for length := 1; length <= len(header); length++ {
		if _, err := io.ReadFull(conn, header[length-1:length]); err != nil {
			return err
		}
		if length < 8 {
			continue
		}
		tail := length - 4
		crc := crc32.ChecksumIEEE(header[:tail])
		if binary.LittleEndian.Uint32(header[tail:length]) != ^crc {
			continue
		}
		if err := waitForCoverReply(conn); err != nil {
			return err
		}
		_, err := conn.Write([]byte("loopback Random Head reply"))
		return err
	}
	return fmt.Errorf("invalid Random Head length or checksum")
}

func waitForCoverReply(conn net.Conn) error {
	conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	defer conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	var unexpected [1]byte
	n, err := conn.Read(unexpected[:])
	timeout, ok := err.(net.Error)
	if n != 0 || !ok || !timeout.Timeout() {
		return fmt.Errorf("SSR sent data before the cover reply")
	}
	return nil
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
	name, param := os.Args[4], os.Args[5]
	auth := newAESAuth(name, param, key)
	chain := newChainAuth(name, param, key)
	var coverMode, coverParam string
	if len(os.Args) > 6 {
		coverMode, coverParam = os.Args[6], os.Args[7]
	}
	ivSize := 0
	if stream, ok := cipher.(*core.StreamCipher); ok {
		ivSize = stream.IVSize()
	}
	var ticket *ticketPeer
	overhead := 0
	if strings.HasPrefix(coverMode, "tls1.2_ticket_") {
		ticket = newTicketPeer(key, coverParam, ivSize)
		overhead = 5
		if chain != nil {
			chain.overhead += overhead
		}
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	go udpEcho(cipher.PacketConn(N.NewEnhancePacketConn(udp)), auth, chain, key, target)
	fmt.Println(tcp.Addr().(*net.TCPAddr).Port)
	for {
		conn, err := tcp.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			if coverMode != "" {
				conn.SetDeadline(time.Now().Add(12 * time.Second))
				var err error
				switch {
				case coverMode == "random_head":
					err = acceptRandomHead(conn)
				case ticket != nil:
					var covered net.Conn
					covered, err = ticket.accept(conn)
					if err == nil {
						conn = covered
					}
				default:
					var covered net.Conn
					covered, err = acceptHTTPCover(conn, coverMode, coverParam, name, ivSize, len(target))
					if err == nil {
						conn = covered
					}
				}
				if err != nil {
					log.Println(err)
					conn.Close()
					return
				}
			}
			if err := echo(conn, cipher, name, param, auth, chain, key, target, overhead); err != nil {
				log.Println(err)
			}
		}()
	}
}
