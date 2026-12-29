// Loopback peers for udp-reply-source-parity.py. Echo the target as a binary
// address, a numeric domain or an unrelated hostname, on one association.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	jls "github.com/metacubex/jls-tls"
	"github.com/metacubex/mihomo/component/ca"
	sq "github.com/metacubex/mihomo/transport/shadowquic"
	"github.com/metacubex/mihomo/transport/socks5"
	mux "github.com/metacubex/sing-mux"
	"github.com/metacubex/sing-quic/hysteria2"
	vmess "github.com/metacubex/sing-vmess"
	"github.com/metacubex/sing/common/bufio"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	"github.com/metacubex/sing/common/uot"
	"github.com/metacubex/smux"
	"github.com/metacubex/tls"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func must[T any](v T, err error) T {
	check(err)
	return v
}

func read(r io.Reader, n int) []byte {
	b := make([]byte, n)
	must(io.ReadFull(r, b))
	return b
}

func reply(target socks5.Addr, payload []byte) socks5.Addr {
	// The SOCKS client uses a Fake-IP for B. Reject an untranslated request:
	// simply echoing the lease itself would not exercise reverse translation.
	switch string(payload) {
	case "binary", "literal4", "hostname":
		if target.String() != "127.0.0.1:14001" {
			panic("expected the resolved second destination")
		}
	}
	switch string(payload) {
	case "hostname":
		return socks5.ParseAddr("reply.test:14999")
	case "literal4", "literal6":
		addr := target.UDPAddr()
		host := addr.IP.String()
		return binary.BigEndian.AppendUint16(append([]byte{3, byte(len(host))}, host...), uint16(addr.Port))
	default:
		return target
	}
}

func serveStream(kind string, stream net.Conn) {
	parser := M.SocksaddrSerializer
	switch kind {
	case "xudp":
		read(stream, 17) // VLESS version and UUID
		read(stream, int(read(stream, 1)[0]))
		if read(stream, 1)[0] != 3 {
			panic("expected VLESS mux")
		}
		must(stream.Write([]byte{0, 0}))
	case "mux":
		must(socks5.ReadAddr0(stream)) // plaintext SS
		must(mux.ReadRequest(stream))
		session := must(smux.Server(stream, nil))
		stream = must(session.AcceptStream())
		if !must(mux.ReadStreamRequest(stream)).PacketAddr {
			panic("expected per-packet addresses")
		}
		must(stream.Write([]byte{0}))
	default:
		must(socks5.ReadAddr0(stream))
		if kind == "uot2" && must(uot.ReadRequest(stream)).IsConnect {
			panic("expected unconnected UOT")
		}
		parser = uot.AddrParser
	}
	for {
		var target M.Socksaddr
		if kind == "xudp" {
			size := must(sq.ReadUint16(stream))
			header := io.LimitReader(stream, int64(size))
			read(header, 5)
			target = must(vmess.AddressSerializer.ReadAddrPort(header))
			must(io.Copy(io.Discard, header)) // optional global ID
		} else {
			var err error
			target, err = parser.ReadAddrPort(stream)
			if err == io.EOF {
				return
			}
			check(err)
		}
		payload := read(stream, int(must(sq.ReadUint16(stream))))
		addr := reply(socks5.ParseAddr(target.String()), payload)
		switch kind {
		case "uot1", "uot2":
			addr[0] = map[byte]byte{1: 0, 4: 1, 3: 2}[addr[0]]
		case "xudp":
			addr[0] = map[byte]byte{1: 1, 4: 3, 3: 2}[addr[0]]
			header := binary.BigEndian.AppendUint16(nil, uint16(5+len(addr)))
			header = append(header, 0, 0, 2, 1, 2)
			header = append(header, addr[len(addr)-2:]...)
			addr = append(header, addr[:len(addr)-2]...)
		}
		frame := binary.BigEndian.AppendUint16(addr, uint16(len(payload)))
		must(stream.Write(append(frame, payload...)))
	}
}

type hy2Peer struct{}

func (hy2Peer) NewConnection(context.Context, net.Conn, M.Metadata) error {
	return net.ErrClosed
}

func (hy2Peer) NewPacketConnection(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
	defer conn.Close()
	reader, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		panic("missing packet reader")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{})
	for {
		packet, target, err := reader.WaitReadPacket()
		if err != nil {
			return err
		}
		// Hysteria 2 always uses textual host:port, including numeric IPs.
		source := reply(socks5.ParseAddr(target.String()), packet.Bytes())
		check(conn.WritePacket(packet, M.ParseSocksaddr(source.String())))
	}
}

func serveShadow(conn *quic.Conn) {
	control := must(conn.AcceptStream(conn.Context()))
	command, _, err := sq.ReadRequest(control)
	check(err)
	if command != sq.CommandAssociateDatagram {
		panic("expected ShadowQUIC UDP association")
	}
	routes := make(map[uint16]socks5.Addr)
	for id := uint16(1); ; id++ {
		packet := must(conn.ReceiveDatagram(conn.Context()))
		targetID, payload, err := sq.DecodeDatagram(packet)
		check(err)
		if routes[targetID] == nil {
			addr, key, err := sq.ReadUDPControl(control)
			check(err)
			routes[key] = addr
		}
		check(sq.WriteUDPControl(control, reply(routes[targetID], payload), id))
		check(conn.SendDatagram(must(sq.EncodeDatagram(id, payload))))
	}
}

func main() {
	kind := os.Args[1]
	local := "127.0.0.1:0"
	if len(os.Args) > 2 && os.Args[2] == "ipv6" {
		local = "[::1]:0"
	}
	switch kind {
	case "uot1", "uot2", "mux", "xudp":
		listener := must(net.Listen("tcp", local))
		fmt.Println(listener.Addr())
		serveStream(kind, must(listener.Accept()))
		return
	}
	socket := must(net.ListenPacket("udp", local))
	if kind == "ss" {
		fmt.Println(socket.LocalAddr())
		var buf [1024]byte
		for {
			n, client, err := socket.ReadFrom(buf[:])
			check(err)
			target := socks5.SplitAddr(buf[:n])
			payload := buf[len(target):n]
			must(socket.WriteTo(append(reply(target, payload), payload...), client))
		}
	}
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	check(err)
	if kind == "hysteria2" {
		pair := must(tls.X509KeyPair([]byte(cert), []byte(key)))
		service := must(hysteria2.NewService[string](hysteria2.ServiceOptions{
			Context: context.Background(), Logger: logger.NOP(), Handler: hy2Peer{},
			TLSConfig:  &tls.Config{Certificates: []tls.Certificate{pair}},
			UDPTimeout: time.Minute, UdpMTU: 1197,
		}))
		service.UpdateUsers([]string{"local"}, []string{"fixture"})
		check(service.Start(socket))
		fmt.Println(socket.LocalAddr())
		select {}
	}
	pair := must(jls.X509KeyPair([]byte(cert), []byte(key)))
	listener := must(quic.Listen(socket, &jls.Config{
		NextProtos: []string{"h3"}, Certificates: []jls.Certificate{pair},
		JLSConfig: &jls.JLSConfig{Enable: true, ServerName: "localhost",
			Users: []jls.JLSUser{{Username: "local", Password: "fixture"}}},
	}, &quic.Config{EnableDatagrams: true, JLSConfig: &quic.JLSConfig{UpstreamAddr: "127.0.0.1:1"}}))
	fmt.Println(socket.LocalAddr())
	serveShadow(must(listener.Accept(context.Background())))
}
