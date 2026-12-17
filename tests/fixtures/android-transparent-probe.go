// Runs inside the disposable origin or proxy network namespace on Android.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

const timeout = 4 * time.Second

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func serve() {
	for _, v := range []string{"4", "6"} {
		host := map[string]string{"4": "198.18.0.2", "6": "fd00:27e::2"}[v]
		listener, err := net.Listen("tcp"+v, net.JoinHostPort(host, "18080"))
		check(err)
		go func() {
			for {
				conn, err := listener.Accept()
				check(err)
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			}
		}()
		socket, err := net.ListenUDP("udp"+v, &net.UDPAddr{IP: net.ParseIP(host), Port: 18080})
		check(err)
		go func() {
			buf := make([]byte, 65536)
			for {
				n, peer, err := socket.ReadFromUDP(buf)
				check(err)
				body := binary.BigEndian.AppendUint16(nil, uint16(peer.Port))
				digest := sha256.Sum256(buf[:n])
				_, err = socket.WriteToUDP(append(body, digest[:]...), peer)
				check(err)
			}
		}()
	}
	fmt.Println("ready")
	select {}
}

type probe struct {
	Network, Source, Target string
	NoDestination           bool
	Port, Limit             int
	conn                    net.Conn
	mapped                  uint16
}

func (p *probe) open() {
	dial := net.Dialer{Timeout: timeout}
	ip := net.ParseIP(p.Source)
	if p.Network == "tcp" {
		dial.LocalAddr = &net.TCPAddr{IP: ip, Port: p.Port}
	} else {
		dial.LocalAddr = &net.UDPAddr{IP: ip, Port: p.Port}
		dial.Control = func(network, address string, raw syscall.RawConn) error {
			var err error
			control := raw.Control(func(fd uintptr) {
				level, option := syscall.IPPROTO_IP, syscall.IP_TOS
				if ip.To4() == nil {
					level, option = syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS
				}
				err = syscall.SetsockoptInt(int(fd), level, option, 46<<2)
			})
			if control != nil {
				return control
			}
			return err
		}
	}
	conn, err := dial.Dial(p.Network, net.JoinHostPort(p.Target, "18080"))
	check(err)
	p.conn = conn
}

func (p *probe) echo() {
	check(p.conn.SetDeadline(time.Now().Add(timeout)))
	if p.Network == "tcp" {
		message := []byte("transparent TCP " + p.Target)
		_, err := p.conn.Write(message)
		check(err)
		reply := make([]byte, len(message))
		_, err = io.ReadFull(p.conn, reply)
		check(err)
		if !bytes.Equal(reply, message) {
			panic("unexpected TCP reply")
		}
		return
	}
	if p.NoDestination {
		check(p.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)))
		_, err := p.conn.Write([]byte("no IPv6 original destination"))
		check(err)
		var reply [64]byte
		_, err = p.conn.Read(reply[:])
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			panic(fmt.Sprintf("expected IPv6 UDP timeout on IPv4 wildcard, got %v", err))
		}
		return
	}
	for _, size := range []int{17, 0, p.Limit - 1, p.Limit, p.Limit + 1, 65000} {
		message := bytes.Repeat([]byte{byte(size)}, size)
		_, err := p.conn.Write(message)
		check(err)
		var reply [64]byte
		n, err := p.conn.Read(reply[:])
		if err != nil {
			panic(fmt.Errorf("UDP %d bytes: %w", size, err))
		}
		port := binary.BigEndian.Uint16(reply[:2])
		digest := sha256.Sum256(message[:min(size, p.Limit)])
		if n != 34 || port == 0 || (p.mapped != 0 && port != p.mapped) || !bytes.Equal(reply[2:n], digest[:]) {
			panic(fmt.Sprintf("UDP size %d, expected source port %d and digest %x, got %x", size, p.mapped, digest, reply[:n]))
		}
		p.mapped = port
	}
}

func request(method, path string, body []byte) []byte {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(method, "http://127.0.0.1:19090/"+path, bytes.NewReader(body))
	check(err)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	check(err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	check(err)
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		panic(fmt.Sprintf("%s returned %d %s", path, res.StatusCode, data))
	}
	return data
}

func main() {
	if os.Args[1] == "echo" {
		serve()
		return
	}
	for i := 0; i < 200; i++ {
		c, err := net.DialTimeout("tcp", "127.0.0.1:19090", 50*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	var probes []probe
	check(json.Unmarshal([]byte(os.Args[1]), &probes))
	for i := range probes {
		p := &probes[i]
		fmt.Fprintln(os.Stderr, p.Network, p.Target, p.Port)
		p.open()
		defer p.conn.Close()
		p.echo()
	}
	fmt.Println(string(request("GET", "connections", nil)))
	if len(os.Args) == 3 {
		request("PUT", "configs?force=true", []byte(os.Args[2]))
		for i := range probes {
			probes[i].echo()
		}
	}
}
