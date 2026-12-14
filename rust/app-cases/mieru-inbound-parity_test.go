// Set up the pinned scratch module as in rust/units/mieru-framing-rs/README.md.
// Copy this file and the unit's reference_{mux_trace,mux_server,mux_client,udp_session}_test.go
// into pkg/protocol of that module. Set MAHORO_MIERU_NAMED_DAEMON to each absolute
// binary path and MAHORO_MIERU_NAMED_FLAVOR to go, native, or front, respectively.
// For Windows executables on Linux, set MAHORO_MIERU_WINE to the Wine binary.
// Set MAHORO_MIERU_TCP_ROTATIONS=350 for a longer same-port replacement run.
// Run from reference/mihomo with that module file:
//
//	go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 45s -v \
//	  -run '^TestMahoroNamedMieruInbound$' github.com/enfein/mieru/v3/pkg/protocol
package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/cipher"
	commonpkg "github.com/enfein/mieru/v3/pkg/common"
)

const (
	namedMieruListener = "named-mieru"
	namedMieruUser     = "first-user"
	namedMieruOther    = "second-user"
	namedMieruOld      = "fixture-password"
	namedMieruNew      = "fixture-rotated-password"
	namedMieruHost     = "named-mieru.fixture"
)

func TestMahoroNamedMieruInbound(t *testing.T) {
	binary := os.Getenv("MAHORO_MIERU_NAMED_DAEMON")
	flavor := os.Getenv("MAHORO_MIERU_NAMED_FLAVOR")
	if binary == "" || (flavor != "go" && flavor != "native" && flavor != "front") {
		t.Fatal("Set MAHORO_MIERU_NAMED_DAEMON and MAHORO_MIERU_NAMED_FLAVOR=go|native|front")
	}
	home := t.TempDir()
	configPath := filepath.Join(home, "config.yaml")
	fallbackLog := filepath.Join(home, "fallback.log")
	ctl := namedMieruFreePort(t)
	portA, portB := namedMieruFreePort(t), namedMieruFreePort(t)
	for portB == portA || portB == ctl {
		portB = namedMieruFreePort(t)
	}
	for portA == ctl || portA == portB {
		portA = namedMieruFreePort(t)
	}
	port := fmt.Sprintf("%d/%d", portA, portB)
	configuration := func(transport, password, proxy string) map[string]any {
		return map[string]any{
			"external-controller": fmt.Sprintf("127.0.0.1:%d", ctl),
			"log-level":           "info",
			"find-process-mode":   "off",
			"hosts":               map[string]string{namedMieruHost: "127.0.0.1"},
			"proxies": []map[string]string{
				{"name": "route-old", "type": "direct"},
				{"name": "route-new", "type": "direct"},
				{"name": "other-user", "type": "direct"},
			},
			"rules": []string{
				"AND,((IN-NAME," + namedMieruListener + "),(IN-USER," + namedMieruUser + "))," + proxy,
				"IN-USER," + namedMieruOther + ",other-user",
				"MATCH,REJECT",
			},
			"listeners": []map[string]any{{
				"type": "mieru", "name": namedMieruListener, "listen": "127.0.0.1", "port": port,
				"transport": transport, "users": map[string]string{namedMieruUser: password, namedMieruOther: namedMieruOld},
			}},
		}
	}

	valid := configuration("TCP", namedMieruOld, "route-old")
	for _, test := range []struct {
		key     string
		value   any
		message string
	}{
		{"transport", nil, "'' has unset fields: transport"},
		{"transport", "tcp", "transport must be TCP or UDP"},
		{"users", map[string]string{}, "users is empty"},
		{"users", map[string]string{"": "fixture"}, "username is empty"},
		{"users", map[string]string{"first-user": strings.Repeat("p", 65)}, "user password exceeds 64 bytes"},
		{"port", "*", "port is not set"},
		{"port", "0-4", "port number 0 is invalid"},
		{"tcp-idle-timeout", -1, "invalid TCP idle timeout: mininum supported value is 60"},
		{"tcp-idle-timeout", 59, "invalid TCP idle timeout: mininum supported value is 60"},
		{"tcp-idle-timeout", int64(9223372037), "is invalid: time: invalid duration"},
	} {
		candidate := configuration("TCP", namedMieruOld, "route-old")
		listener := candidate["listeners"].([]map[string]any)[0]
		if test.value == nil {
			delete(listener, test.key)
		} else {
			listener[test.key] = test.value
		}
		namedMieruTestConfig(t, binary, home, configPath, fallbackLog, candidate, test.message)
	}
	namedMieruTestConfig(t, binary, home, configPath, fallbackLog, valid, "")
	namedMieruTestConfig(t, binary, home, configPath, fallbackLog, configuration("UDP", namedMieruOld, "route-old"), "")
	mandatory := configuration("TCP", namedMieruNew, "route-new")
	mandatory["listeners"].([]map[string]any)[0]["user-hint-is-mandatory"] = true
	namedMieruTestConfig(t, binary, home, configPath, fallbackLog, mandatory, "")
	for _, seconds := range []int64{0, 60, 9223372036} {
		candidate := configuration("TCP", namedMieruOld, "route-old")
		candidate["listeners"].([]map[string]any)[0]["tcp-idle-timeout"] = seconds
		namedMieruTestConfig(t, binary, home, configPath, fallbackLog, candidate, "")
	}
	if log, _ := os.ReadFile(fallbackLog); len(log) != 0 {
		t.Fatalf("supported configuration used fallback: %s", log)
	}
	rotations := 2
	if value := os.Getenv("MAHORO_MIERU_TCP_ROTATIONS"); value != "" {
		count, err := strconv.ParseUint(value, 10, 16)
		if err != nil || count == 0 {
			t.Fatalf("invalid TCP rotation count %q", value)
		}
		rotations = int(count)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second+time.Duration(rotations)*4*time.Second)
	defer cancel()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", ctl)
	namedMieruWriteConfig(t, configPath, valid)
	process := namedMieruCommand(ctx, binary, home, configPath, fallbackLog)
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
	httpClient := &http.Client{Timeout: time.Second}
	namedMieruAwait(t, ctx, func() error {
		return namedMieruHTTP(httpClient, "GET", baseURL+"/version", nil, nil)
	})
	if flavor == "go" {
		namedMieruAwait(t, ctx, func() error {
			data, err := os.ReadFile(daemonLog.Name())
			if err != nil {
				return err
			}
			if !bytes.Contains(data, []byte("Mieru["+namedMieruListener+"] proxy listening")) {
				return fmt.Errorf("the pinned listener has not finished starting")
			}
			return nil
		})
	}
	// The controller can start before pinned initial application resumes forwarding.
	namedMieruReload(t, httpClient, baseURL, valid)
	tcp := namedMieruTCPEcho(t, ctx)
	a, peerA := namedMieruUDPEcho(t, ctx)
	b, peerB := namedMieruUDPEcho(t, ctx)

	carrier, source, carrierDone := namedMieruCarrier(t, ctx, portA, namedMieruUser, namedMieruOld)
	other, secondSource, otherDone := namedMieruCarrier(t, ctx, portB, namedMieruOther, namedMieruOld)
	stream := namedMieruOpen(t, carrier, 501, constant.Socks5ConnectCmd, model.AddrSpec{FQDN: tcp.IP.String(), Port: tcp.Port})
	otherTCP := namedMieruOpen(t, other, 601, constant.Socks5ConnectCmd, model.AddrSpec{IP: tcp.IP, Port: tcp.Port})
	mahoroMuxRead(t, stream, []byte("echo greeting"))
	mahoroMuxRead(t, otherTCP, []byte("echo greeting"))
	mahoroMuxEchoBytes(t, stream, 0xa1)
	mahoroMuxEchoBytes(t, otherTCP, 0xa2)
	knownIP := namedMieruConnection(t, ctx, httpClient, baseURL, "tcp", source, portA, namedMieruUser, "route-old")
	if knownIP["host"] != "" || knownIP["destinationIP"] != tcp.IP.String() {
		t.Fatalf("the numeric domain field should become an IP destination: %v", knownIP)
	}
	namedMieruConnection(t, ctx, httpClient, baseURL, "tcp", secondSource, portB, namedMieruOther, "other-user")

	bind := model.AddrSpec{IP: net.IPv4zero}
	udp1 := namedMieruOpen(t, carrier, 502, constant.Socks5UDPAssociateCmd, bind)
	udp2 := namedMieruOpen(t, carrier, 503, constant.Socks5UDPAssociateCmd, bind)
	namedMieruExchange(t, udp1, a, []byte("through the first association"))
	namedMieruExchange(t, udp2, b, nil)
	if first, second := namedMieruPeer(t, ctx, peerA), namedMieruPeer(t, ctx, peerB); first != second {
		t.Fatalf("the same carrier got two UDP NAT sockets %q and %q", first, second)
	}
	if err := udp1.Close(); err != nil {
		t.Fatal(err)
	}
	namedMieruExchange(t, udp2, a, []byte("the second association survives"))
	_ = namedMieruPeer(t, ctx, peerA)
	namedMieruConnection(t, ctx, httpClient, baseURL, "udp", source, portA, namedMieruUser, "route-old")

	// Rules can change while the named listener and its authenticated carrier stay live.
	namedMieruReload(t, httpClient, baseURL, configuration("TCP", namedMieruOld, "route-new"))
	mahoroMuxEchoBytes(t, stream, 0xb1)
	namedMieruExchange(t, udp2, b, []byte("UDP association survives rules reload"))
	_ = namedMieruPeer(t, ctx, peerB)
	newTCP := namedMieruOpen(t, carrier, 504, constant.Socks5ConnectCmd, model.AddrSpec{FQDN: namedMieruHost, Port: tcp.Port})
	mahoroMuxRead(t, newTCP, []byte("echo greeting"))
	mahoroMuxEchoBytes(t, newTCP, 0xb2)
	namedMieruConnection(t, ctx, httpClient, baseURL, "tcp", source, portA, namedMieruUser, "route-old")
	namedMieruConnection(t, ctx, httpClient, baseURL, "tcp", source, portA, namedMieruUser, "route-new")

	// Replacing the users on the same ports closes all of this listener's carriers.
	namedMieruReload(t, httpClient, baseURL, configuration("TCP", namedMieruNew, "route-new"))
	closeWait, cancelClose := context.WithTimeout(ctx, 8*time.Second)
	defer cancelClose()
	for _, lifetime := range []namedMieruLifetime{carrierDone, otherDone} {
		select {
		case <-lifetime.transportEnded:
		case <-closeWait.Done():
			t.Fatal("old TCP carrier stayed open after listener replacement")
		}
	}
	// After the sockets close, Go waits for each logical session's worker
	// goroutines in turn. Keep this local cleanup separate from the wire deadline.
	cleanup, cancelCleanup := context.WithTimeout(ctx, 8*time.Second)
	defer cancelCleanup()
	for _, lifetime := range []namedMieruLifetime{carrierDone, otherDone} {
		select {
		case <-lifetime.closed:
		case <-cleanup.Done():
			t.Fatal("Go client did not finish closing the old sessions")
		}
	}
	for _, established := range []*Session{stream, newTCP, otherTCP, udp2} {
		_ = established.SetReadDeadline(time.Now().Add(time.Second))
		var empty [1]byte
		if n, err := established.Read(empty[:]); n != 0 || (err != io.EOF && err != io.ErrUnexpectedEOF && err != io.ErrClosedPipe) {
			t.Fatalf("old logical session stayed open after reload: (%d, %v)", n, err)
		}
	}
	reloaded, newSource, _ := namedMieruCarrier(t, ctx, portA, namedMieruUser, namedMieruNew)
	fresh := namedMieruOpen(t, reloaded, 701, constant.Socks5ConnectCmd, model.AddrSpec{IP: tcp.IP, Port: tcp.Port})
	mahoroMuxRead(t, fresh, []byte("echo greeting"))
	mahoroMuxEchoBytes(t, fresh, 0xc1)
	freshUDP := namedMieruOpen(t, reloaded, 702, constant.Socks5UDPAssociateCmd, bind)
	namedMieruExchange(t, freshUDP, a, []byte("rotated credentials"))
	_ = namedMieruPeer(t, ctx, peerA)
	namedMieruConnection(t, ctx, httpClient, baseURL, "udp", newSource, portA, namedMieruUser, "route-new")

	// The same account can only use another account's nonce hint with optional hints.
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(portA))
	destination := model.AddrSpec{IP: tcp.IP, Port: tcp.Port}
	optional, _, _ := namedMieruHintedCarrier(t, ctx, address, namedMieruUser, namedMieruNew, namedMieruOther)
	allowed := namedMieruOpen(t, optional, 801, constant.Socks5ConnectCmd, destination)
	mahoroMuxRead(t, allowed, []byte("echo greeting"))
	namedMieruReload(t, httpClient, baseURL, mandatory)
	required, _, _ := namedMieruCarrier(t, ctx, portA, namedMieruUser, namedMieruNew)
	matched := namedMieruOpen(t, required, 802, constant.Socks5ConnectCmd, destination)
	mahoroMuxRead(t, matched, []byte("echo greeting"))
	mismatch, _, _ := namedMieruHintedCarrier(t, ctx, address, namedMieruUser, namedMieruNew, namedMieruOther)
	rejected := NewSession(803, true, commonpkg.DefaultMTU, nil, nil)
	if err := mismatch.AddSession(rejected, nil); err != nil {
		t.Fatal(err)
	}
	_ = rejected.SetDeadline(time.Now().Add(2 * time.Second))
	request := model.Request{Command: constant.Socks5ConnectCmd, DstAddr: destination}
	if err := request.WriteToSocks5(rejected); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := rejected.Read(buf[:]); n != 0 || err == nil {
		t.Fatalf("mandatory mismatched hint accepted: %d bytes, %v", n, err)
	}
	mahoroMuxEchoBytes(t, matched, 0xd1)

	// Keep both ports busy with authenticated carriers during each account
	// replacement. A transient bind failure used to leave both ports closed.
	var previous []namedMieruLifetime
	for i := 0; i < rotations; i++ {
		password := fmt.Sprintf("rotated-fixture-%d", i)
		namedMieruReload(t, httpClient, baseURL, configuration("TCP", password, "route-new"))
		for _, carrier := range previous {
			select {
			case <-carrier.transportEnded:
			case <-time.After(4 * time.Second):
				t.Fatalf("rotation %d retained a previous TCP carrier", i+1)
			}
		}
		first, _, firstDone := namedMieruCarrier(t, ctx, portA, namedMieruUser, password)
		second, _, secondDone := namedMieruCarrier(t, ctx, portB, namedMieruOther, namedMieruOld)
		previous = []namedMieruLifetime{firstDone, secondDone}
		for _, carrier := range []*StreamUnderlay{first, second} {
			stream := namedMieruOpen(t, carrier, 901, constant.Socks5ConnectCmd, destination)
			mahoroMuxRead(t, stream, []byte("echo greeting"))
			mahoroMuxEchoBytes(t, stream, 0xe1)
		}
	}
	t.Logf("%d successful TCP account rotations over both listener ports", rotations)
	if log, _ := os.ReadFile(fallbackLog); len(log) != 0 {
		t.Fatalf("named TCP daemon used fallback: %s", log)
	}
}

func namedMieruWriteConfig(t *testing.T, path string, config map[string]any) {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func namedMieruCommand(ctx context.Context, binary, home, path, fallback string, extra ...string) *exec.Cmd {
	var args []string
	if wine := os.Getenv("MAHORO_MIERU_WINE"); wine != "" {
		nativePath := func(name string) string {
			return "Z:" + strings.ReplaceAll(name, "/", "\\")
		}
		home, path, fallback = nativePath(home), nativePath(path), nativePath(fallback)
		args = append(args, binary)
		binary = wine
	}
	args = append(args, "-d", home, "-f", path)
	command := exec.CommandContext(ctx, binary, append(args, extra...)...)
	command.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+fallback)
	return command
}

func namedMieruTestConfig(t *testing.T, binary, home, path, fallback string, config map[string]any, message string) {
	t.Helper()
	namedMieruWriteConfig(t, path, config)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := namedMieruCommand(ctx, binary, home, path, fallback, "-t")
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || (message == "") != (err == nil) || !strings.Contains(string(output), message) {
		t.Fatalf("configuration test expected %q: (%v)\n%s", message, err, output)
	}
}

func namedMieruFreePort(t *testing.T) int {
	t.Helper()
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return socket.Addr().(*net.TCPAddr).Port
}

func namedMieruAwait(t *testing.T, ctx context.Context, run func() error) {
	t.Helper()
	for {
		err := run()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(err)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func namedMieruHTTP(client *http.Client, method, url string, body []byte, response any) error {
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	result, err := client.Do(request)
	if err != nil {
		return err
	}
	defer result.Body.Close()
	if result.StatusCode < 200 || result.StatusCode >= 300 {
		data, _ := io.ReadAll(result.Body)
		return fmt.Errorf("%s %s %s: %s", method, url, result.Status, data)
	}
	if response != nil {
		return json.NewDecoder(result.Body).Decode(response)
	}
	return nil
}

func namedMieruReload(t *testing.T, client *http.Client, url string, config map[string]any) {
	t.Helper()
	payload, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"payload": string(payload)})
	if err != nil {
		t.Fatal(err)
	}
	reloadClient := *client
	reloadClient.Timeout = 8 * time.Second
	if err := namedMieruHTTP(&reloadClient, "PUT", url+"/configs?force=true", body, nil); err != nil {
		t.Fatal(err)
	}
}

func namedMieruConnection(t *testing.T, ctx context.Context, client *http.Client, url, network string, source, port int, user, route string) map[string]any {
	t.Helper()
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var metadata map[string]any
	namedMieruAwait(t, lookup, func() error {
		var response struct {
			Connections []struct {
				Metadata map[string]any
				Chains   []string
			}
		}
		if err := namedMieruHTTP(client, "GET", url+"/connections", nil, &response); err != nil {
			return err
		}
		for _, conn := range response.Connections {
			meta := conn.Metadata
			if meta["inboundName"] == namedMieruListener && meta["network"] == network &&
				meta["type"] == "Mieru" && meta["inboundUser"] == user &&
				meta["sourceIP"] == "127.0.0.1" && meta["sourcePort"] == strconv.Itoa(source) &&
				meta["inboundIP"] == "127.0.0.1" && meta["inboundPort"] == strconv.Itoa(port) &&
				len(conn.Chains) == 1 && conn.Chains[0] == route {
				metadata = meta
				return nil
			}
		}
		return fmt.Errorf("missing %s tracking for %s:%d via %q: %+v", network, user, source, route, response.Connections)
	})
	return metadata
}

type namedMieruLifetime struct {
	transportEnded <-chan time.Time
	closed         <-chan struct{}
}

func namedMieruCarrier(t *testing.T, ctx context.Context, port int, user, password string) (*StreamUnderlay, int, namedMieruLifetime) {
	t.Helper()
	return namedMieruCarrierTo(t, ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), user, password)
}

func namedMieruCarrierTo(t *testing.T, ctx context.Context, address, user, password string) (*StreamUnderlay, int, namedMieruLifetime) {
	t.Helper()
	return namedMieruHintedCarrier(t, ctx, address, user, password, user)
}

func namedMieruHintedCarrier(t *testing.T, ctx context.Context, address, user, password, hint string) (*StreamUnderlay, int, namedMieruLifetime) {
	t.Helper()
	dialer := net.Dialer{Timeout: time.Second}
	var socket net.Conn
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	namedMieruAwait(t, lookup, func() error {
		var err error
		socket, err = dialer.DialContext(lookup, "tcp", address)
		return err
	})
	block, err := cipher.BlockCipherFromPassword(cipher.HashPassword([]byte(password), []byte(user)), false)
	if err != nil {
		_ = socket.Close()
		t.Fatal(err)
	}
	block.SetBlockContext(cipher.BlockContext{UserName: hint})
	carrier := &StreamUnderlay{
		baseUnderlay: *newBaseUnderlay(true, commonpkg.DefaultMTU, nil), conn: socket, block: block,
		sessionCleanTicker: time.NewTicker(sessionCleanInterval),
	}
	t.Cleanup(func() { _ = carrier.Close() })
	done := make(chan struct{})
	transportEnded := make(chan time.Time, 1)
	go func() {
		defer close(done)
		_ = carrier.RunEventLoop(ctx)
		transportEnded <- time.Now()
		_ = carrier.Close()
	}()
	return carrier, socket.LocalAddr().(*net.TCPAddr).Port, namedMieruLifetime{transportEnded, done}
}

func namedMieruOpen(t *testing.T, carrier *StreamUnderlay, id uint32, command byte, target model.AddrSpec) *Session {
	t.Helper()
	stream := NewSession(id, true, commonpkg.DefaultMTU, nil, nil)
	if err := carrier.AddSession(stream, nil); err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	request := model.Request{Command: command, DstAddr: target}
	if err := request.WriteToSocks5(stream); err != nil {
		t.Fatal(err)
	}
	var response model.Response
	if err := response.ReadFromSocks5(stream); err != nil {
		t.Fatal(err)
	}
	if response.Reply != constant.Socks5ReplySuccess || response.BindAddr.Port != 0 || !response.BindAddr.IP.Equal(net.IPv4zero) {
		t.Fatalf("unexpected SOCKS reply: %+v", response)
	}
	return stream
}

func namedMieruExchange(t *testing.T, session *Session, target *net.UDPAddr, payload []byte) {
	t.Helper()
	_ = session.SetDeadline(time.Now().Add(3 * time.Second))
	tunnel := common.NewPacketOverStreamTunnel(session)
	packets := common.NewUDPAssociateWrapper(tunnel)
	if _, err := packets.WriteTo(payload, target); err != nil {
		t.Fatal(err)
	}
	source, response, err := mahoroReadUDP(tunnel)
	if err != nil || source.String() != target.String() || !bytes.Equal(response, payload) {
		t.Fatalf("UDP reply from %v with %q: %v", source, response, err)
	}
}

func namedMieruPeer(t *testing.T, ctx context.Context, peers <-chan string) string {
	t.Helper()
	select {
	case peer := <-peers:
		return peer
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return ""
	}
}

func namedMieruTCPEcho(t *testing.T, ctx context.Context) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	deadline, _ := ctx.Deadline()
	go func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(deadline)
				if _, err := io.WriteString(conn, "echo greeting"); err != nil {
					return
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

func namedMieruUDPEcho(t *testing.T, ctx context.Context) (*net.UDPAddr, <-chan string) {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	peers := make(chan string, 8)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			select {
			case peers <- peer.String():
			case <-ctx.Done():
				return
			}
			if _, err := socket.WriteToUDP(buffer[:n], peer); err != nil && !errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr), peers
}
