// Exercise one Android daemon and a local tsnet peer in an isolated network.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
)

const mixed = "127.0.0.1:17890"
const nameserver = "127.0.0.1:19553"

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func lookup(name string, kind uint16, want string) {
	request := new(dns.Msg).SetQuestion(dns.Fqdn(name), kind)
	client := &dns.Client{Timeout: 4 * time.Second}
	until := time.Now().Add(20 * time.Second)
	for {
		reply, _, err := client.Exchange(request, nameserver)
		if err == nil && reply.Rcode == dns.RcodeSuccess && reply.Id == request.Id {
			if want == "" && len(reply.Answer) == 0 {
				return
			}
			for _, record := range reply.Answer {
				switch rr := record.(type) {
				case *dns.A:
					if rr.A.String() == want {
						return
					}
				case *dns.AAAA:
					if rr.AAAA.String() == want {
						return
					}
				case *dns.PTR:
					if rr.Ptr == want {
						return
					}
				}
			}
		}
		if time.Now().After(until) {
			panic(fmt.Sprintf("DNS %s %d expected %s, received %v (%v)", name, kind, want, reply, err))
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func tcp(host, port string) {
	dialer, err := proxy.SOCKS5("tcp", mixed, nil, &net.Dialer{Timeout: 5 * time.Second})
	check(err)
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(8 * time.Second)))
	sent := bytes.Repeat([]byte("Android overlay echo"), 192)
	_, err = conn.Write(sent)
	check(err)
	got := make([]byte, len(sent))
	_, err = io.ReadFull(conn, got)
	check(err)
	if !bytes.Equal(sent, got) {
		panic("TCP response changed")
	}
}

func udp(endpoint string) {
	conn, err := net.DialTimeout("tcp", mixed, 3*time.Second)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(6 * time.Second)))
	_, err = conn.Write([]byte{5, 1, 0})
	check(err)
	var reply [4]byte
	_, err = io.ReadFull(conn, reply[:2])
	check(err)
	if reply[0] != 5 || reply[1] != 0 {
		panic("SOCKS authentication failed")
	}
	_, err = conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	check(err)
	_, err = io.ReadFull(conn, reply[:])
	check(err)
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		panic("UDP association rejected")
	}
	_, err = io.CopyN(io.Discard, conn, map[byte]int64{1: 6, 4: 18}[reply[3]])
	check(err)
	host, port, err := net.SplitHostPort(endpoint)
	check(err)
	ip := net.ParseIP(host)
	addressType := byte(4)
	if v4 := ip.To4(); v4 != nil {
		ip, addressType = v4, 1
	}
	number, err := strconv.ParseUint(port, 10, 16)
	check(err)
	header := append([]byte{0, 0, 0, addressType}, ip...)
	header = binary.BigEndian.AppendUint16(header, uint16(number))
	packet := append(header, []byte("Android overlay datagram")...)
	socket, err := net.Dial("udp", mixed)
	check(err)
	defer socket.Close()
	check(socket.SetDeadline(time.Now().Add(8 * time.Second)))
	_, err = socket.Write(packet)
	check(err)
	got := make([]byte, 2048)
	n, err := socket.Read(got)
	check(err)
	if !bytes.Equal(got[:n], packet) {
		panic("UDP response changed")
	}
}

func main() {
	var peer map[string]string
	check(json.Unmarshal([]byte(os.Args[1]), &peer))
	const name = "seed.peers.mahoro.test"
	lookup(name, dns.TypeA, peer["ipv4"])
	// MagicDNS selects the node's first address. Its IPv6 address remains
	// reachable directly and through the IPv6 split resolver.
	lookup(name, dns.TypeAAAA, "")
	lookup("forward.v6split.mahoro.test", dns.TypeAAAA, peer["ipv6"])
	lookup("static.peers.mahoro.test", dns.TypeA, "100.66.77.250")
	for _, ip := range []string{peer["ipv4"], peer["ipv6"]} {
		reverse, err := dns.ReverseAddr(ip)
		check(err)
		lookup(reverse, dns.TypePTR, name+".")
	}
	lookup("forward.split.mahoro.test", dns.TypeA, "100.66.77.240")
	lookup("truncate.split.mahoro.test", dns.TypeA, "100.66.77.241")
	_, port, err := net.SplitHostPort(peer["tcp"])
	check(err)
	for _, host := range []string{name, peer["ipv4"], peer["ipv6"], "stream.v6split.mahoro.test"} {
		tcp(host, port)
	}
	udp(peer["udp"])
	udp(peer["udp6"])
	fmt.Println("private MagicDNS, split UDP and TCP DNS, IPv4 and IPv6 TCP and UDP passed")
}
