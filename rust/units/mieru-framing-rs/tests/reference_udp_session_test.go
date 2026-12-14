// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"google.golang.org/protobuf/proto"
)

const mahoroUDPOverTCPUser, mahoroUDPOverTCPPassword = "udp-fixture", "fixture-password"

func TestMahoroMieruUDPOverTCP(t *testing.T) {
	mahoroSessionOverCarrier(t, false)
}

func TestMahoroMieruUDPOverPacket(t *testing.T) {
	mahoroSessionOverCarrier(t, true)
}

func mahoroSessionOverCarrier(t *testing.T, packet bool) {
	suffix := ""
	if packet {
		suffix = "-udp"
	}
	peer := os.Getenv("MAHORO_MIERU_UDP_SESSION_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_UDP_SESSION_PEER must point to the Rust session_udp example")
	}
	t.Run("Go_client_Rust_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		done := make(chan error, 1)
		tcpTarget := mahoroMuxEcho(t, "U", false, deadline, done)
		a, b := mahoroUDPEcho(t, deadline), mahoroUDPEcho(t, deadline)
		process := exec.CommandContext(ctx, peer, "server"+suffix, strconv.Itoa(tcpTarget.Port), strconv.Itoa(a.Port), strconv.Itoa(b.Port))
		process.Stderr = os.Stderr
		stdout, err := process.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := process.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); _ = process.Wait() }()
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		block, err := cipher.BlockCipherFromPassword(cipher.HashPassword([]byte(mahoroUDPOverTCPPassword), []byte(mahoroUDPOverTCPUser)), packet)
		if err != nil {
			t.Fatal(err)
		}
		block.SetBlockContext(cipher.BlockContext{UserName: mahoroUDPOverTCPUser})
		var client Underlay
		address := "127.0.0.1:" + strings.TrimSpace(line)
		if packet {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			remote, err := net.ResolveUDPAddr("udp4", address)
			if err != nil {
				t.Fatal(err)
			}
			client = &PacketUnderlay{
				baseUnderlay: *newBaseUnderlay(true, 1400, nil), conn: socket, block: block, serverAddr: remote,
				sessionCleanTicker: time.NewTicker(sessionCleanInterval),
			}
		} else {
			dialer := net.Dialer{Deadline: deadline}
			socket, err := dialer.DialContext(ctx, "tcp4", address)
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			client = &StreamUnderlay{
				baseUnderlay: *newBaseUnderlay(true, 1400, nil), conn: socket, block: block,
				sessionCleanTicker: time.NewTicker(sessionCleanInterval),
			}
		}
		defer client.Close()
		go func() { _ = client.RunEventLoop(ctx) }()
		tcp := mahoroMuxBeginConnect(t, client, 41, tcpTarget)
		mahoroMuxFinishConnect(t, tcp, "U")
		udp := NewSession(42, true, 1400, nil, nil)
		if err := client.AddSession(udp, nil); err != nil {
			t.Fatal(err)
		}
		_ = udp.SetDeadline(deadline)
		// The reference client can send any customary initial hint, which the
		// named server ignores in favor of the destinations in each packet.
		request := model.Request{Command: constant.Socks5UDPAssociateCmd, DstAddr: model.AddrSpec{IP: a.IP, Port: a.Port}}
		if err := request.WriteToSocks5(udp); err != nil {
			t.Fatal(err)
		}
		var response model.Response
		if err := response.ReadFromSocks5(udp); err != nil {
			t.Fatal(err)
		}
		if response.Reply != constant.Socks5ReplySuccess || !response.BindAddr.IP.Equal(net.IPv4zero) || response.BindAddr.Port != 0 {
			t.Fatalf("application UDP reply: %+v", response)
		}
		tunnel := common.NewPacketOverStreamTunnel(udp)
		packets := common.NewUDPAssociateWrapper(tunnel)
		for _, p := range []struct {
			target  *net.UDPAddr
			payload []byte
		}{{a, bytes.Repeat([]byte{0xa1, 0, 0xff, 0xb7}, 10*1024)}, {b, nil}, {a, []byte("third")}} {
			if _, err := packets.WriteTo(p.payload, p.target); err != nil {
				t.Fatal(err)
			}
			source, received, err := mahoroReadUDP(tunnel)
			if err != nil {
				t.Fatal(err)
			}
			if source.String() != p.target.String() || !bytes.Equal(received, p.payload) {
				t.Fatalf("UDP response has source %s and %d bytes", source, len(received))
			}
		}
		if err := udp.Close(); err != nil {
			t.Fatal(err)
		}
		mahoroMuxEchoBytes(t, tcp, 0x41)
		if err := tcp.Close(); err != nil {
			t.Fatal(err)
		}
		mahoroMuxEchoFinished(t, ctx, done)
		_ = client.Close()
		if packet {
			// Packet listeners remain bound for additional peers until stopped.
			return
		}
		if err := process.Wait(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("Rust_client_Go_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		done := make(chan error, 1)
		tcpTarget := mahoroMuxEcho(t, "U", false, deadline, done)
		a, b := mahoroUDPEcho(t, deadline), mahoroUDPEcho(t, deadline)
		var port int
		var udpSocket *net.UDPConn
		var listener *net.TCPListener
		if packet {
			var err error
			udpSocket, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer udpSocket.Close()
			port = udpSocket.LocalAddr().(*net.UDPAddr).Port
		} else {
			listener = mahoroMuxClientListener(t, deadline)
			port = listener.Addr().(*net.TCPAddr).Port
		}
		process := exec.CommandContext(ctx, peer, "client"+suffix, strconv.Itoa(port), strconv.Itoa(tcpTarget.Port), strconv.Itoa(a.Port), strconv.Itoa(b.Port))
		process.Stderr = os.Stderr
		if err := process.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); _ = process.Wait() }()
		mux := NewMux(false).SetServerUsers(map[string]*appctlpb.User{
			mahoroUDPOverTCPUser: {Name: proto.String(mahoroUDPOverTCPUser), Password: proto.String(mahoroUDPOverTCPPassword)},
		})
		var server Underlay
		var ready <-chan *Session
		if packet {
			underlay := &PacketUnderlay{
				baseUnderlay: *newBaseUnderlay(false, 1400, nil), conn: udpSocket,
				sessionCleanTicker: time.NewTicker(sessionCleanInterval), serverUsers: &mux.serverUsers,
			}
			server, ready = underlay, underlay.readySessions
		} else {
			socket, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			_ = listener.Close() // All logical sessions must use the one accepted socket.
			_ = socket.SetDeadline(deadline)
			underlay := mux.serverWrapTCPConn(socket, 1400, nil).(*StreamUnderlay)
			server, ready = underlay, underlay.readySessions
		}
		defer server.Close()
		go func() { _ = server.RunEventLoop(ctx) }()

		relayed := make(chan error, 2)
		for _, command := range []byte{constant.Socks5ConnectCmd, constant.Socks5UDPAssociateCmd} {
			var stream *Session
			select {
			case stream = <-ready:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_ = stream.SetDeadline(deadline)
			var request model.Request
			if err := request.ReadFromSocks5(stream); err != nil {
				t.Fatal(err)
			}
			if request.Command != command || stream.UserName() != mahoroUDPOverTCPUser {
				t.Fatalf("authenticated request: %+v from %q", request, stream.UserName())
			}
			switch command {
			case constant.Socks5ConnectCmd:
				if request.DstAddr.Port != tcpTarget.Port || !tcpTarget.IP.Equal(request.DstAddr.IP) {
					t.Fatalf("CONNECT target: %+v", request.DstAddr)
				}
				go func() { relayed <- mahoroMuxClientRelay(stream, tcpTarget, deadline) }()
			case constant.Socks5UDPAssociateCmd:
				if request.DstAddr.Port != a.Port || !request.DstAddr.IP.Equal(a.IP) {
					t.Fatalf("UDP ASSOCIATE hint: %+v", request.DstAddr)
				}
				go func() { relayed <- mahoroRelayUDP(stream, deadline, a, b) }()
			}
		}
		mahoroMuxEchoFinished(t, ctx, relayed)
		mahoroMuxEchoFinished(t, ctx, relayed)
		mahoroMuxEchoFinished(t, ctx, done)
		if err := process.Wait(); err != nil {
			t.Fatal(err)
		}
	})
}

func mahoroUDPEcho(t *testing.T, deadline time.Time) *net.UDPAddr {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	_ = socket.SetDeadline(deadline)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, source, err := socket.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := socket.WriteToUDP(buf[:n], source); err != nil {
				return
			}
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr)
}

func mahoroReadUDP(tunnel *common.PacketOverStreamTunnel) (*net.UDPAddr, []byte, error) {
	data := make([]byte, 65535)
	n, _, err := tunnel.ReadFrom(data)
	if err != nil {
		return nil, nil, err
	}
	if n < 3 || !bytes.Equal(data[:3], []byte{0, 0, 0}) {
		return nil, nil, fmt.Errorf("unexpected SOCKS UDP header")
	}
	remainder := bytes.NewBuffer(data[3:n])
	var target model.AddrSpec
	if err := target.ReadFromSocks5(remainder); err != nil {
		return nil, nil, err
	}
	return &net.UDPAddr{IP: target.IP, Port: target.Port}, remainder.Bytes(), nil
}

func mahoroRelayUDP(stream *Session, deadline time.Time, a, b *net.UDPAddr) error {
	defer stream.Close()
	if err := model.WriteSocks5Response(stream, constant.Socks5ReplySuccess, model.AddrSpec{IP: net.IPv4zero}); err != nil {
		return err
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer socket.Close()
	_ = socket.SetDeadline(deadline)
	tunnel := common.NewPacketOverStreamTunnel(stream)
	packets := common.NewUDPAssociateWrapper(tunnel)
	buf := make([]byte, 65535)
	for _, want := range []*net.UDPAddr{a, b, a} {
		dst, payload, err := mahoroReadUDP(tunnel)
		if err != nil {
			return err
		}
		if dst.String() != want.String() {
			return fmt.Errorf("UDP request targeted %s, want %s", dst, want)
		}
		if _, err := socket.WriteToUDP(payload, dst); err != nil {
			return err
		}
		n, source, err := socket.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if _, err := packets.WriteTo(buf[:n], source); err != nil {
			return err
		}
	}
	if _, _, err := mahoroReadUDP(tunnel); err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("expected end of UDP association, got %v", err)
	}
	return nil
}
