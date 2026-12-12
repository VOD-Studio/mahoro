// Use the same pinned scratch module setup as mieru-inbound-parity_test.go.
// Copy both app tests to pkg/protocol, set MAHORO_MIERU_NAMED_DAEMON and
// MAHORO_MIERU_NAMED_FLAVOR for each binary, then run in reference/mihomo:
//
//	go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 110s -v \
//	  -run '^TestMahoroNamedMieruTCPIdle$' github.com/enfein/mieru/v3/pkg/protocol
package protocol

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
)

func TestMahoroNamedMieruTCPIdle(t *testing.T) {
	binary := os.Getenv("MAHORO_MIERU_NAMED_DAEMON")
	if binary == "" {
		t.Fatal("Set MAHORO_MIERU_NAMED_DAEMON to the daemon binary")
	}
	const idle = 60 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	home := t.TempDir()
	path := filepath.Join(home, "config.yaml")
	fallback := filepath.Join(home, "fallback.log")
	ctl := namedMieruFreePort(t)
	used := map[int]bool{ctl: true}
	minimum, disabled := int(idle/time.Second), 0
	types := []struct {
		name    string
		seconds *int
	}{{"configured", &minimum}, {"omitted", nil}, {"zero", &disabled}}
	listeners := make([]map[string]any, 0, len(types))
	addresses := make([]string, 0, len(types))
	for _, profile := range types {
		port := namedMieruFreePort(t)
		for used[port] {
			port = namedMieruFreePort(t)
		}
		used[port] = true
		// Separate carrier and target address families in the local test topology.
		listener := map[string]any{
			"type": "mieru", "name": profile.name, "listen": "::1", "port": port,
			"transport": "TCP", "users": map[string]string{namedMieruUser: namedMieruOld},
		}
		if profile.seconds != nil {
			listener["tcp-idle-timeout"] = *profile.seconds
		}
		listeners = append(listeners, listener)
		addresses = append(addresses, net.JoinHostPort("::1", strconv.Itoa(port)))
	}
	config := map[string]any{
		"external-controller": net.JoinHostPort("127.0.0.1", strconv.Itoa(ctl)),
		"log-level":           "warning",
		"ipv6":                true,
		"listeners":           listeners,
		"rules":               []string{"IN-USER," + namedMieruUser + ",DIRECT", "MATCH,REJECT"},
	}
	namedMieruWriteConfig(t, path, config)
	process := exec.CommandContext(ctx, binary, "-d", home, "-f", path)
	process.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+fallback)
	daemonLog, err := os.Create(filepath.Join(home, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer daemonLog.Close()
	process.Stdout, process.Stderr = daemonLog, daemonLog
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = process.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(daemonLog.Name())
			t.Logf("daemon output:\n%s", data)
		}
	}()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", ctl)
	client := &http.Client{Timeout: time.Second}
	namedMieruAwait(t, ctx, func() error {
		return namedMieruHTTP(client, "GET", baseURL+"/version", nil, nil)
	})
	namedMieruReload(t, client, baseURL, config)
	echo := namedMieruTCPEcho(t, ctx)
	target := model.AddrSpec{IP: echo.IP, Port: echo.Port}
	open := func(carrier *StreamUnderlay, id uint32) *Session {
		session := namedMieruOpen(t, carrier, id, constant.Socks5ConnectCmd, target)
		mahoroMuxRead(t, session, []byte("echo greeting"))
		_ = session.SetDeadline(time.Time{})
		return session
	}
	omitted, _, defaultLifetime := namedMieruCarrierTo(t, ctx, addresses[1], namedMieruUser, namedMieruOld)
	defaultStream := open(omitted, 610)
	zero, _, zeroLifetime := namedMieruCarrierTo(t, ctx, addresses[2], namedMieruUser, namedMieruOld)
	zeroStream := open(zero, 620)
	timed, _, timedLifetime := namedMieruCarrierTo(t, ctx, addresses[0], namedMieruUser, namedMieruOld)
	streamA := open(timed, 630)
	streamB := open(timed, 631)
	mahoroMuxWrite(t, streamA, []byte("ordinary traffic before idle"))
	mahoroMuxRead(t, streamA, []byte("ordinary traffic before idle"))
	firstActivity := time.Now()

	select {
	case ended := <-timedLifetime.transportEnded:
		t.Fatalf("configured carrier ended before refresh after %v", ended.Sub(firstActivity))
	case <-time.After(10 * time.Second):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	refreshedAt := time.Now()
	mahoroMuxWrite(t, streamB, []byte("a sibling refreshes the carrier"))
	mahoroMuxRead(t, streamB, []byte("a sibling refreshes the carrier"))
	select {
	case ended := <-timedLifetime.transportEnded:
		t.Fatalf("configured carrier ended on its original deadline after %v", ended.Sub(firstActivity))
	case <-time.After(time.Until(firstActivity.Add(idle + 6*time.Second))):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case ended := <-timedLifetime.transportEnded:
		elapsed := ended.Sub(refreshedAt)
		if elapsed < idle-250*time.Millisecond || elapsed > idle+7*time.Second {
			t.Fatalf("carrier ended after %v idle, want 60s plus up to one five-second sweep", elapsed)
		}
		t.Logf("configured carrier closed after %.2fs idle following sibling traffic", elapsed.Seconds())
	case <-time.After(time.Until(refreshedAt.Add(idle + 7*time.Second))):
		t.Fatal("configured carrier did not close on idle")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-timedLifetime.closed:
	case <-time.After(6 * time.Second):
		t.Fatal("carrier shutdown did not release its logical sessions")
	}
	for _, stream := range []*Session{streamA, streamB} {
		_ = stream.SetReadDeadline(time.Now().Add(time.Second))
		var extra [1]byte
		if n, err := stream.Read(extra[:]); n != 0 || (err != io.EOF && err != io.ErrUnexpectedEOF && err != io.ErrClosedPipe) {
			t.Fatalf("logical session survived carrier expiry: (%d, %v)", n, err)
		}
	}
	for i, lifetime := range []namedMieruLifetime{defaultLifetime, zeroLifetime} {
		select {
		case <-lifetime.transportEnded:
			t.Fatalf("%s disabled timeout unexpectedly closed its carrier", types[i+1].name)
		default:
		}
	}
	for _, stream := range []*Session{defaultStream, zeroStream} {
		mahoroMuxWrite(t, stream, []byte("timeout is disabled"))
		mahoroMuxRead(t, stream, []byte("timeout is disabled"))
	}
	fresh, _, _ := namedMieruCarrierTo(t, ctx, addresses[0], namedMieruUser, namedMieruOld)
	stream := open(fresh, 632)
	mahoroMuxWrite(t, stream, []byte("fresh carrier after expiry"))
	mahoroMuxRead(t, stream, []byte("fresh carrier after expiry"))
	if log, _ := os.ReadFile(fallback); len(log) != 0 {
		t.Fatalf("configured idle listener used fallback: %s", log)
	}
}
