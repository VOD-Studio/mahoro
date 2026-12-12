// Added to an isolated copy of the pinned Mieru server API package for this test.
package server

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

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

type mahoroClientTestListener struct{ net.Listener }

func (l mahoroClientTestListener) Listen(_ context.Context, _, address string) (net.Listener, error) {
	if address != l.Addr().String() {
		return nil, fmt.Errorf("unexpected test listener address %q", address)
	}
	return l.Listener, nil
}

func TestMahoroMieruClientConnectSession(t *testing.T) {
	binary := os.Getenv("MAHORO_MIERU_CLIENT_SESSION_PEER")
	if binary == "" {
		t.Fatal("MAHORO_MIERU_CLIENT_SESSION_PEER must point to the Rust session_client example")
	}
	for _, mode := range []string{"client-close", "server-close", "refusal"} {
		t.Run(mode, func(t *testing.T) {
			mahoroMieruClientConnect(t, binary, mode)
		})
	}
}

func mahoroMieruClientConnect(t *testing.T, binary, mode string) {
	t.Helper()
	carrier, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	echo, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := echo.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	port := carrier.Addr().(*net.TCPAddr).Port
	server := NewServer()
	config := &ServerConfig{
		Config: &appctlpb.ServerConfig{
			ListenIPAddress: proto.String("127.0.0.1"),
			Users: []*appctlpb.User{{
				Name: proto.String("loopback-user"), Password: proto.String("fixture-password"),
			}},
			PortBindings: []*appctlpb.PortBinding{{
				Port: proto.Int32(int32(port)), Protocol: appctlpb.TransportProtocol_TCP.Enum(),
			}},
			AdvancedSettings: &appctlpb.ServerAdvancedSettings{UserHintIsMandatory: proto.Bool(true)},
		},
		StreamListenerFactory: mahoroClientTestListener{carrier},
	}
	if err := server.Store(config); err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	target := echo.Addr().(*net.TCPAddr)
	cmd := exec.CommandContext(ctx, binary, mode, strconv.Itoa(port), strconv.Itoa(target.Port))
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			if err := cmd.Wait(); err != nil {
				t.Logf("Rust client ended: %v", err)
			}
		}
	}()

	app, request, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if authenticated := app.(apicommon.UserContext).UserName(); authenticated != "loopback-user" {
		t.Fatalf("authenticated as %q", authenticated)
	}
	if request.Command != constant.Socks5ConnectCmd || !request.DstAddr.IP.Equal(target.IP) ||
		request.DstAddr.Port != target.Port {
		t.Fatalf("unexpected CONNECT destination: %+v", request)
	}

	status := constant.Socks5ReplySuccess
	if mode == "refusal" {
		status = constant.Socks5ReplyConnectionRefused
	}
	if err := model.WriteSocks5Response(app, status, model.AddrSpec{IP: net.IPv4zero}); err != nil {
		t.Fatal(err)
	}
	if status == constant.Socks5ReplySuccess {
		mahoroClientRelay(t, ctx, app, echo, target, mode == "server-close")
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
}

func mahoroClientRelay(t *testing.T, ctx context.Context, app net.Conn, echo *net.TCPListener, target *net.TCPAddr, closeTarget bool) {
	t.Helper()
	echoDone := make(chan error, 1)
	go func() {
		echoDone <- mahoroClientEcho(echo, closeTarget)
	}()
	upstream, err := net.DialTCP("tcp4", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	deadline, _ := ctx.Deadline()
	if err := upstream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(upstream, app)
		if err == nil {
			err = upstream.CloseWrite()
		}
		readDone <- err
	}()
	if _, err := io.Copy(app, upstream); err != nil {
		t.Fatal(err)
	}
	if closeTarget {
		if err := app.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, done := range []<-chan error{echoDone, readDone} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func mahoroClientEcho(listener *net.TCPListener, closeTarget bool) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("server-first greeting")); err != nil {
		return err
	}
	expected := bytes.Repeat([]byte("0123456789abc\x00\xfe\xff"), 8192)
	data := make([]byte, len(expected))
	if _, err := io.ReadFull(conn, data); err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return fmt.Errorf("upstream did not receive the application data")
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	if closeTarget {
		return nil
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("upstream expected EOF, read %d bytes, %v", n, err)
	}
	return nil
}
