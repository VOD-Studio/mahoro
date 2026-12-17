package main

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/ssr/tools"
)

type chainAuth struct {
	key, userKey []byte
	userID       *uint32
	protocol     string
	sizeTables   [][]int
	overhead     int
}

func newChainAuth(name, param string, key []byte) *chainAuth {
	if name != "auth_chain_a" && name != "auth_chain_b" {
		return nil
	}
	auth := &chainAuth{key: key, userKey: key, protocol: name, overhead: 4}
	parts := strings.SplitN(param, ":", 3)
	if len(parts) > 1 && parts[1] != "" {
		if id, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
			uid := uint32(id)
			auth.userID, auth.userKey = &uid, []byte(parts[1])
		}
	}
	if name == "auth_chain_b" {
		var random tools.XorShift128Plus
		random.InitFromBin(key)
		for _, geometry := range [][2]uint64{{8, 4}, {16, 8}} {
			sizes := make([]int, random.Next()%geometry[0]+geometry[1])
			for i := range sizes {
				sizes[i] = int(random.Next() % 2340 % 2040 % 1440)
			}
			sort.Ints(sizes)
			auth.sizeTables = append(auth.sizeTables, sizes)
		}
	}
	return auth
}

func (a *chainAuth) padding(dataLen int, hash []byte) (int, int) {
	if dataLen > 1440 || (a.protocol == "auth_chain_b" && dataLen == 1440) {
		return 0, 0
	}
	var r tools.XorShift128Plus
	r.InitFromBinAndLength(bytes.Clone(hash), dataLen)
	padding := 0
	choose := true
	for _, table := range a.sizeTables {
		minimum := sort.SearchInts(table, dataLen+a.overhead)
		choice := minimum + int(r.Next()%uint64(len(table)))
		if choice < len(table) {
			padding, choose = table[choice]-dataLen-a.overhead, false
			break
		}
		choose = choice == minimum+len(table)-1
	}
	if choose {
		limit := uint64(1021)
		switch {
		case dataLen > 1300:
			limit = 31
		case dataLen > 900:
			limit = 127
		case dataLen > 400:
			limit = 521
		}
		padding = int(r.Next() % limit)
	}
	if dataLen == 0 || padding == 0 {
		return padding, 0
	}
	return padding, int(r.Next() % 8589934609 % uint64(padding))
}

func chainCipher(userKey, hash []byte) *rc4.Cipher {
	b64 := base64.StdEncoding
	cipher, _ := rc4.NewCipher(core.Kdf(b64.EncodeToString(userKey)+b64.EncodeToString(hash), 16))
	return cipher
}

type chainFrames struct {
	cipher *rc4.Cipher
	hash   []byte
	key    []byte
	seq    uint32
}

func (f *chainFrames) update(frame []byte) {
	binary.LittleEndian.PutUint32(f.key[len(f.key)-4:], f.seq)
	f.seq++
	f.hash = tools.HmacMD5(f.key, frame)
}

func (a *chainAuth) readFrame(conn net.Conn, f *chainFrames) ([]byte, error) {
	var tag [2]byte
	if _, err := io.ReadFull(conn, tag[:]); err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint16(tag[:]) ^ binary.LittleEndian.Uint16(f.hash[14:]))
	padding, offset := a.padding(n, f.hash)
	if n+padding >= 4096 {
		return nil, fmt.Errorf("unexpected Auth Chain payload length %d", n)
	}
	frame := make([]byte, 4+n+padding)
	copy(frame, tag[:])
	if _, err := io.ReadFull(conn, frame[2:]); err != nil {
		return nil, err
	}
	f.update(frame[:len(frame)-2])
	if !hmac.Equal(frame[len(frame)-2:], f.hash[:2]) {
		return nil, fmt.Errorf("Auth Chain frame tag mismatch")
	}
	data := frame[2+offset : 2+offset+n]
	f.cipher.XORKeyStream(data, data)
	return data, nil
}

func (a *chainAuth) writeFrame(f *chainFrames, data []byte) []byte {
	n := len(data)
	padding, offset := a.padding(n, f.hash)
	frame := make([]byte, 4+n+padding)
	rand.Read(frame[2 : len(frame)-2])
	binary.LittleEndian.PutUint16(frame, uint16(n)^binary.LittleEndian.Uint16(f.hash[14:]))
	f.cipher.XORKeyStream(frame[2+offset:2+offset+n], data)
	f.update(frame[:len(frame)-2])
	copy(frame[len(frame)-2:], f.hash[:2])
	return frame
}

func (a *chainAuth) echo(conn net.Conn, iv, target []byte) error {
	var header [36]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	clientHash := tools.HmacMD5(append(bytes.Clone(iv), a.key...), header[:4])
	serverHash := tools.HmacMD5(a.userKey, header[12:32])
	uid := binary.LittleEndian.Uint32(header[12:16]) ^ binary.LittleEndian.Uint32(clientHash[8:12])
	if !hmac.Equal(clientHash[:8], header[4:12]) || !hmac.Equal(serverHash[:4], header[32:]) ||
		(a.userID != nil && uid != *a.userID) {
		return fmt.Errorf("Auth Chain header mismatch")
	}
	block, err := aes.NewCipher(core.Kdf(base64.StdEncoding.EncodeToString(a.userKey)+a.protocol, 16))
	if err != nil {
		return err
	}
	var metadata [16]byte
	block.Decrypt(metadata[:], header[16:32])
	if binary.LittleEndian.Uint32(metadata[12:]) != uint32(a.overhead) {
		return fmt.Errorf("unexpected Auth Chain overhead")
	}
	reader := chainFrames{chainCipher(a.userKey, clientHash), clientHash, append(bytes.Clone(a.userKey), make([]byte, 4)...), 1}
	writer := chainFrames{chainCipher(a.userKey, clientHash), serverHash, bytes.Clone(reader.key), 1}
	data, err := a.readFrame(conn, &reader)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, target) {
		return fmt.Errorf("Auth Chain target mismatch")
	}
	// The first server payload includes two bytes of MSS before the application payload.
	frame := a.writeFrame(&writer, append([]byte{0xb4, 0x05}, metadata[:12]...))
	for _, chunk := range [][]byte{frame[:2], frame[2:5], frame[5:]} {
		if _, err := conn.Write(chunk); err != nil {
			return err
		}
	}
	for {
		data, err := a.readFrame(conn, &reader)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := conn.Write(a.writeFrame(&writer, data)); err != nil {
			return err
		}
	}
}

func chainDatagramPadding(hash []byte) int {
	var r tools.XorShift128Plus
	r.InitFromBin(hash)
	return int(r.Next() % 127)
}

func (a *chainAuth) replyPacket(packet, target []byte) ([]byte, error) {
	n := len(packet)
	if n < 8 || !hmac.Equal(tools.HmacMD5(a.userKey, packet[:n-1])[:1], packet[n-1:]) {
		return nil, fmt.Errorf("Auth Chain datagram tag mismatch")
	}
	requestHash := tools.HmacMD5(a.key, packet[n-8:n-5])
	uid := binary.LittleEndian.Uint32(packet[n-5:]) ^ binary.LittleEndian.Uint32(requestHash)
	size := n - 8 - chainDatagramPadding(requestHash)
	if size < len(target) || (a.userID != nil && uid != *a.userID) {
		return nil, fmt.Errorf("Auth Chain datagram target length or user mismatch")
	}
	payload := packet[:size]
	chainCipher(a.userKey, requestHash).XORKeyStream(payload, payload)
	if !bytes.HasPrefix(payload, target) {
		return nil, fmt.Errorf("Auth Chain datagram target mismatch")
	}
	var nonce [7]byte
	rand.Read(nonce[:])
	responseHash := tools.HmacMD5(a.key, nonce[:])
	padding := chainDatagramPadding(responseHash)
	reply := make([]byte, size+padding+8)
	chainCipher(a.userKey, responseHash).XORKeyStream(reply[:size], payload)
	rand.Read(reply[size : size+padding])
	copy(reply[size+padding:], nonce[:])
	reply[len(reply)-1] = tools.HmacMD5(a.userKey, reply[:len(reply)-1])[0]
	return reply, nil
}
