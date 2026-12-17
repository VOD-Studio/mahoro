// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func TestMahoroMieruTCPMuxClient(t *testing.T) {
	peer := os.Getenv("MAHORO_MIERU_MUX_CLIENT_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_MUX_CLIENT_PEER must point to the Rust session_mux_client example")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	listener := mahoroMuxClientListener(t, deadline)
	echoDone := make(chan error, 3)
	routeA := mahoroMuxClientListener(t, deadline)
	routeB := mahoroMuxClientListener(t, deadline)
	routeC := mahoroMuxClientListener(t, deadline)
	aClosed := make(chan struct{})
	go mahoroMuxClientEcho(routeA, "A", []byte{0xa1, 0xa2}, deadline, echoDone, aClosed)
	go mahoroMuxClientEcho(routeB, "B", []byte{0xb1, 0xb2, 0xb3}, deadline, echoDone, aClosed)
	go mahoroMuxClientEcho(routeC, "C", []byte{0xc1}, deadline, echoDone, aClosed)

	ports := []string{strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)}
	targets := make(map[int]*net.TCPAddr)
	for _, route := range []*net.TCPListener{routeA, routeB, routeC} {
		address := route.Addr().(*net.TCPAddr)
		targets[address.Port] = address
		ports = append(ports, strconv.Itoa(address.Port))
	}
	cmd := exec.CommandContext(ctx, peer, ports...)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	socket, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	// Only this one carrier is accepted. Further CONNECT requests must use it.
	_ = listener.Close()
	const user, password = "mux-fixture", "fixture-password"
	registry := NewMux(false).SetServerUsers(map[string]*appctlpb.User{
		user: {Name: proto.String(user), Password: proto.String(password)},
	})
	server := registry.serverWrapTCPConn(socket, 1400, nil).(*StreamUnderlay)
	defer server.Close()
	go func() { _ = server.RunEventLoop(ctx) }()

	go func() {
		<-ctx.Done()
		_ = socket.Close()
	}()
	accepted := make(map[int]uint32)
	relayDone := make(chan error, 3)
	for i := 0; i < 3; i++ {
		var stream *Session
		select {
		case stream = <-server.readySessions:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		_ = stream.SetReadDeadline(deadline)
		var request model.Request
		if err := request.ReadFromSocks5(stream); err != nil {
			t.Fatal(err)
		}
		target := targets[request.DstAddr.Port]
		if request.Command != constant.Socks5ConnectCmd || target == nil ||
			!target.IP.Equal(request.DstAddr.IP) || stream.UserName() != user {
			t.Fatalf("unexpected authenticated CONNECT: %v from %q", request, stream.UserName())
		}
		if _, duplicate := accepted[target.Port]; duplicate {
			t.Fatalf("duplicate logical route %v", target)
		}
		accepted[target.Port] = stream.id
		go func() {
			relayDone <- mahoroMuxClientRelay(stream, target, deadline)
		}()
	}
	for i := 0; i < 3; i++ {
		mahoroMuxEchoFinished(t, ctx, echoDone)
		mahoroMuxEchoFinished(t, ctx, relayDone)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func mahoroMuxClientListener(t *testing.T, deadline time.Time) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return listener
}

func mahoroMuxClientRelay(stream *Session, target *net.TCPAddr, deadline time.Time) error {
	defer stream.Close()
	if err := model.WriteSocks5Response(stream, constant.Socks5ReplySuccess, model.AddrSpec{IP: net.IPv4zero}); err != nil {
		return err
	}
	dialer := net.Dialer{Deadline: deadline}
	upstream, err := dialer.Dial("tcp4", target.String())
	if err != nil {
		return err
	}
	defer upstream.Close()
	socket := upstream.(*net.TCPConn)
	if err := socket.SetDeadline(deadline); err != nil {
		return err
	}
	uploaded := make(chan error, 1)
	go func() {
		_, err := io.Copy(socket, stream)
		_ = socket.CloseWrite()
		uploaded <- err
	}()
	if _, err := io.Copy(stream, socket); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	return <-uploaded
}

func mahoroMuxClientEcho(listener *net.TCPListener, name string, markers []byte, deadline time.Time, done chan<- error, aClosed chan struct{}) {
	conn, err := listener.AcceptTCP()
	if err != nil {
		done <- err
		return
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		done <- err
		return
	}
	if _, err := fmt.Fprint(conn, name+" greeting"); err != nil {
		done <- err
		return
	}
	for _, marker := range markers {
		data := make([]byte, 128*1024)
		if _, err := io.ReadFull(conn, data); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(data, mahoroMuxPayload(marker)) {
			done <- fmt.Errorf("route %s received unexpected application data", name)
			return
		}
		if marker == 0xb2 {
			select {
			case <-aClosed:
			case <-time.After(time.Until(deadline)):
				done <- fmt.Errorf("A did not close before B continued")
				return
			}
		}
		if _, err := conn.Write(data); err != nil {
			done <- err
			return
		}
	}
	if name != "C" {
		var extra [1]byte
		if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
			done <- fmt.Errorf("route %s expected EOF, got %d bytes: %v", name, n, err)
			return
		}
	}
	if name == "A" {
		close(aClosed)
	}
	done <- nil
}
