package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/ssr/tools"
)

var ticketFinished = []byte{0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 32}
var ticketData = []byte{0x17, 3, 3}

type ticketPeer struct {
	key  []byte
	host []string
	iv   int
	mu   sync.Mutex
	id   []byte
}

func newTicketPeer(key []byte, hosts string, iv int) *ticketPeer {
	if hosts == "" {
		hosts = "127.0.0.1"
	}
	if last := hosts[len(hosts)-1]; last >= '0' && last <= '9' {
		hosts = ""
	}
	return &ticketPeer{key: key, host: strings.Split(hosts, ","), iv: iv}
}

func (p *ticketPeer) verifyExtensions(ext []byte) error {
	order := []uint16{0xff01, 0, 0x17, 0x23, 0x0d, 5, 0x12, 0x7550, 0x0b, 0x0a}
	for _, want := range order {
		if len(ext) < 4 || binary.BigEndian.Uint16(ext) != want {
			return fmt.Errorf("unexpected SSR TLS extension sequence")
		}
		length := int(binary.BigEndian.Uint16(ext[2:4]))
		if length > len(ext)-4 {
			return fmt.Errorf("unexpected SSR TLS extension length")
		}
		value := ext[4 : 4+length]
		switch want {
		case 0:
			if length < 5 || int(binary.BigEndian.Uint16(value)) != length-2 ||
				value[2] != 0 || int(binary.BigEndian.Uint16(value[3:5])) != length-5 ||
				!slices.Contains(p.host, string(value[5:])) {
				return fmt.Errorf("unexpected SSR TLS server name")
			}
		case 0x23:
			if length < 128 || length > 384 || length%16 != 0 {
				return fmt.Errorf("unexpected SSR TLS ticket size")
			}
		}
		ext = ext[4+length:]
	}
	if len(ext) != 0 {
		return fmt.Errorf("unexpected trailing SSR TLS extensions")
	}
	return nil
}

func (p *ticketPeer) accept(conn net.Conn) (net.Conn, error) {
	var record [5]byte
	if _, err := io.ReadFull(conn, record[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(record[3:]))
	if !bytes.Equal(record[:3], []byte{0x16, 3, 1}) || length < 106 || length > 2048 {
		return nil, fmt.Errorf("unexpected SSR TLS ClientHello record")
	}
	message := make([]byte, length)
	if _, err := io.ReadFull(conn, message); err != nil {
		return nil, err
	}
	hello := message[4:]
	if message[0] != 1 || message[1] != 0 || int(binary.BigEndian.Uint16(message[2:])) != len(hello) ||
		!bytes.Equal(hello[:2], []byte{3, 3}) || hello[34] != 32 ||
		binary.BigEndian.Uint16(hello[67:]) != 28 || !bytes.Equal(hello[97:99], []byte{1, 0}) ||
		int(binary.BigEndian.Uint16(hello[99:])) != len(hello)-101 {
		return nil, fmt.Errorf("unexpected SSR TLS ClientHello structure")
	}
	id := hello[35:67]
	key := append(bytes.Clone(p.key), id...)
	if !hmac.Equal(hello[24:34], tools.HmacSHA1(key, hello[2:24])[:10]) {
		return nil, fmt.Errorf("unexpected SSR TLS ClientHello authentication")
	}
	stamp := time.Unix(int64(binary.BigEndian.Uint32(hello[2:6])), 0)
	if delta := time.Since(stamp); delta < -10*time.Second || delta > 10*time.Second {
		return nil, fmt.Errorf("unexpected SSR TLS timestamp")
	}
	if err := p.verifyExtensions(hello[101:]); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.id == nil {
		p.id = bytes.Clone(id)
	}
	sameID := bytes.Equal(p.id, id)
	p.mu.Unlock()
	if !sameID {
		return nil, fmt.Errorf("SSR TLS session ID changed between connections")
	}
	if err := waitForCoverReply(conn); err != nil {
		return nil, err
	}
	answer := []byte{3, 3}
	answer = append(answer, make([]byte, 22)...)
	rand.Read(answer[2:])
	answer = append(answer, tools.HmacSHA1(key, answer[2:])[:10]...)
	answer = append(answer, 32)
	answer = append(answer, id...)
	answer = append(answer, 0xc0, 0x2f, 0)
	flight := []byte{0x16, 3, 3}
	flight = binary.BigEndian.AppendUint16(flight, uint16(len(answer)+4))
	flight = append(flight, 2, 0)
	flight = binary.BigEndian.AppendUint16(flight, uint16(len(answer)))
	flight = append(flight, answer...)
	flight = append(flight, ticketFinished...)
	nonce := make([]byte, 22)
	rand.Read(nonce)
	flight = append(flight, nonce...)
	flight = append(flight, tools.HmacSHA1(key, flight)[:10]...)
	if _, err := conn.Write(flight); err != nil {
		return nil, err
	}
	var finished [43]byte
	if _, err := io.ReadFull(conn, finished[:]); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(finished[:], ticketFinished) ||
		!hmac.Equal(finished[33:], tools.HmacSHA1(key, finished[:33])[:10]) {
		return nil, fmt.Errorf("unexpected SSR TLS client Finished flight")
	}
	return &ticketRecords{Conn: conn, initialIV: p.iv, firstReply: true}, nil
}

type ticketRecords struct {
	net.Conn
	remaining  int
	initialIV  int
	firstReply bool
}

func (c *ticketRecords) Read(data []byte) (int, error) {
	for c.remaining == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		if !bytes.HasPrefix(header[:], ticketData) {
			return 0, fmt.Errorf("unexpected SSR TLS application record")
		}
		c.remaining = int(binary.BigEndian.Uint16(header[3:]))
		if c.initialIV != 0 && c.remaining != c.initialIV {
			return 0, fmt.Errorf("expected first SSR TLS data record to contain only the IV")
		}
		c.initialIV = 0
	}
	n, err := c.Conn.Read(data[:min(len(data), c.remaining)])
	c.remaining -= n
	return n, err
}

func (c *ticketRecords) Write(data []byte) (int, error) {
	for sent := 0; sent < len(data); {
		n := min(len(data)-sent, 1543)
		frame := append(bytes.Clone(ticketData), 0, 0)
		binary.BigEndian.PutUint16(frame[3:], uint16(n))
		frame = append(frame, data[sent:sent+n]...)
		if c.firstReply {
			c.firstReply = false
			if _, err := c.Conn.Write(frame[:3]); err != nil {
				return sent, err
			}
			frame = frame[3:]
		}
		if _, err := c.Conn.Write(frame); err != nil {
			return sent, err
		}
		sent += n
	}
	return len(data), nil
}
