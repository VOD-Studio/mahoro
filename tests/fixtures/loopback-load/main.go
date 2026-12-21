// Loopback-only load generator for benchmark-resources.py. No external modules.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"time"
)

var (
	proxy   = flag.Int("port", 0, "proxy or DNS listener")
	kind    = flag.String("kind", "upload", "upload, download, ip, domain, udp, hosts, cache, upstream")
	streams = flag.Int("workers", 1, "number of simultaneous flows")
	count   = flag.Int("n", 1, "requests or MiB per flow")
	ip      = net.IPv4(127, 0, 0, 1)
	block   = bytes.Repeat([]byte{0x2a}, 256*1024)
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func expect(s net.Conn, want []byte) {
	buf := make([]byte, len(want))
	_, err := io.ReadFull(s, buf)
	check(err)
	if !bytes.Equal(buf, want) {
		panic(fmt.Sprintf("got %x, want %x", buf, want))
	}
}

func tcpTarget(c net.Conn) {
	defer c.Close()
	check(c.SetDeadline(time.Now().Add(15 * time.Second)))
	expect(c, []byte{1})
	_, err := c.Write([]byte{2})
	check(err)
	if *kind == "upload" {
		receive(c)
	} else if *kind == "download" {
		expect(c, []byte{0})
		send(c)
	}
}

func send(c net.Conn) {
	for range *count * 4 {
		_, err := c.Write(block)
		check(err)
	}
	expect(c, []byte{3})
}

func receive(c net.Conn) {
	_, err := io.CopyN(io.Discard, c, int64(*count)<<20)
	check(err)
	_, err = c.Write([]byte{3})
	check(err)
}

func negotiate(source net.IP) net.Conn {
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: source}}
	c, err := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(*proxy))
	check(err)
	check(c.SetDeadline(time.Now().Add(15 * time.Second)))
	_, err = c.Write([]byte{5, 1, 0})
	check(err)
	expect(c, []byte{5, 0})
	return c
}

// Keep the control connection open. The relay can be the listener itself
// (Mihomo and Mahoro) or a dedicated port for this association (Concord).
func associate() (net.Conn, int) {
	c := negotiate(ip)
	_, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	check(err)
	expect(c, []byte{5, 0, 0, 1, 127, 0, 0, 1})
	var port [2]byte
	_, err = io.ReadFull(c, port[:])
	check(err)
	return c, int(binary.BigEndian.Uint16(port[:]))
}

func connect(port int) net.Conn {
	c := negotiate(net.IPv4(127, 0, 0, 2))
	addr := []byte{5, 1, 0, 1, 127, 0, 0, 1}
	if *kind == "domain" {
		const domain = "echo.bench.test"
		addr = append([]byte{5, 1, 0, 3, byte(len(domain))}, domain...)
	}
	_, err := c.Write(binary.BigEndian.AppendUint16(addr, uint16(port)))
	check(err)
	expect(c, []byte{5, 0, 0, 1})
	_, err = io.CopyN(io.Discard, c, 6)
	check(err)
	_, err = c.Write([]byte{1})
	check(err)
	expect(c, []byte{2})
	return c
}

func query(i int, port int) []byte {
	if *kind == "udp" {
		p := make([]byte, 10+1024)
		copy(p, []byte{0, 0, 0, 1, 127, 0, 0, 1})
		binary.BigEndian.PutUint16(p[8:], uint16(port))
		binary.BigEndian.PutUint32(p[10:], uint32(i))
		return p
	}
	name := *kind
	if name == "upstream" {
		name += strconv.Itoa(i)
	}
	p := []byte{byte(i >> 8), byte(i), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, byte(len(name))}
	p = append(p, name...)
	return append(p, "\x05bench\x04test\x00\x00\x01\x00\x01"...)
}

func run(worker, port int, ready chan<- bool, start <-chan struct{}) []time.Duration {
	if *kind == "upload" || *kind == "download" {
		c := connect(port)
		defer c.Close()
		ready <- true
		<-start
		if *kind == "upload" {
			send(c)
		} else {
			_, err := c.Write([]byte{0})
			check(err)
			receive(c)
		}
		return nil
	}
	lat := make([]time.Duration, *count)
	if *kind == "ip" || *kind == "domain" {
		ready <- true
		<-start
		for i := range lat {
			t := time.Now()
			c := connect(port)
			lat[i] = time.Since(t)
			// The echo has been verified. Abort only these short probes so
			// TIME_WAIT on the bound source IP cannot skew later soak rounds.
			check(c.(*net.TCPConn).SetLinger(0))
			check(c.Close())
		}
		return lat
	}
	relay := *proxy
	if *kind == "udp" {
		control, assigned := associate()
		defer control.Close()
		relay = assigned
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: relay})
	check(err)
	defer c.Close()
	buf := make([]byte, 2048)
	ready <- true
	<-start
	for i := range lat {
		p := query(worker*(*count)+i, port)
		check(c.SetDeadline(time.Now().Add(3 * time.Second)))
		t := time.Now()
		_, err = c.Write(p)
		check(err)
		n, err := c.Read(buf)
		check(err)
		lat[i] = time.Since(t)
		if *kind == "udp" {
			if !bytes.Equal(buf[:n], p) {
				panic("UDP response mismatch")
			}
		} else if n < len(p)+16 || !bytes.Equal(p[:2], buf[:2]) || buf[3]&15 != 0 || binary.BigEndian.Uint16(buf[6:]) != 1 || !bytes.Equal(buf[12:len(p)], p[12:]) || !bytes.Contains(buf[len(p):n], []byte{0, 4, 198, 51, 100, 1}) {
			panic(fmt.Sprintf("invalid DNS response %x", buf[:n]))
		}
	}
	return lat
}

func main() {
	flag.Parse()
	port := 0
	switch *kind {
	case "udp":
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		check(err)
		port = u.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 2048)
			for {
				n, peer, err := u.ReadFromUDPAddrPort(buf)
				check(err)
				_, err = u.WriteToUDPAddrPort(buf[:n], peer)
				check(err)
			}
		}()
	case "hosts", "cache", "upstream":
	case "upload", "download", "ip", "domain":
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
		check(err)
		port = l.Addr().(*net.TCPAddr).Port
		go func() {
			for {
				c, err := l.Accept()
				check(err)
				go tcpTarget(c)
			}
		}()
	default:
		panic("unknown workload")
	}
	ready, start := make(chan bool), make(chan struct{})
	out := make(chan []time.Duration)
	for worker := range *streams {
		go func() { out <- run(worker, port, ready, start) }()
	}
	for range *streams {
		<-ready
	}
	var values []time.Duration
	t := time.Now()
	close(start)
	for range *streams {
		values = append(values, <-out...)
	}
	elapsed := time.Since(t).Seconds()
	rate := float64((*count)*(*streams)) / elapsed
	metrics := map[string]float64{}
	if len(values) == 0 {
		metrics["MiB_s"] = rate
	} else {
		slices.Sort(values)
		metrics["qps"] = rate
		for _, p := range []int{50, 99} {
			metrics[fmt.Sprintf("p%d_us", p)] = float64(values[(len(values)-1)*p/100]) / 1e3
		}
	}
	check(json.NewEncoder(os.Stdout).Encode(metrics))
}
