// Compare non-Linux REDIR and unavailable TPROXY behavior. From reference/mihomo
// run go test -c -o /tmp/transparent ../../rust/app-cases/transparent-platform-parity_test.go
// (or set GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 when cross compiling).
// Invoke the resulting test with -test.v -original <path> -build <path> -front-door <path>.
// In a disposable FreeBSD guest with an active PF rdr rule, pass -redir-port 17839
// -pf-source 127.0.0.2:17838 to check an actual redirect to 127.0.0.1:17839.
package transparent_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

var (
	original   = flag.String("original", "", "fixed Go daemon")
	standalone = flag.String("build", "", "Rust daemon")
	front      = flag.String("front-door", "", "Rust front door")
	redirPort  = flag.Int("redir-port", 0, "fixed local REDIR port for a preconfigured PF rule")
	pfSource   = flag.String("pf-source", "", "loopback endpoint redirected to the REDIR port")
)

func unusedPorts(t *testing.T, count int) []int {
	t.Helper()
	ports := make([]int, count)
	for i := range ports {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		ports[i] = listener.Addr().(*net.TCPAddr).Port
	}
	return ports
}

func endpoint(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func acceptedThenClosed(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatalf("REDIR %s did not accept TCP: %v", address, err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	n, err := conn.Read(b)
	if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("REDIR %s did not close on failed destination lookup: %d %v", address, n, err)
	}
}

func verify(t *testing.T, binary string) {
	home := t.TempDir()
	ports := unusedPorts(t, 6)
	ctl, redir, tp, named, namedTP, next := ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	if *redirPort != 0 {
		redir = *redirPort
	}
	path := filepath.Join(home, "config.yaml")
	config := fmt.Sprintf(`external-controller: 127.0.0.1:%d
allow-lan: true
ipv6: true
redir-port: %d
tproxy-port: %d
listeners:
  - {name: Lo, type: redir, listen: "127.0.0.1", port: %d}
  - {name: Tp, type: tproxy, listen: "127.0.0.1", port: %d}
rules: ["MATCH,REJECT"]
`, ctl, redir, tp, named, namedTP)
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(home, "fallback.log")
	cmd := exec.Command(binary, "-d", home, "-f", path)
	cmd.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+journal)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
		if data, err := os.ReadFile(journal); len(data) != 0 || (err != nil && !os.IsNotExist(err)) {
			t.Errorf("unexpected fallback: %q %v", data, err)
		}
	}()
	client := http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	url := "http://" + endpoint("127.0.0.1", ctl) + "/configs"
	// The controller can serve requests before the initial listener bind.
	check := func(expected int) {
		t.Helper()
		wait := time.Now().Add(15 * time.Second)
		for {
			resp, err := client.Get(url)
			if err != nil {
				if time.Now().After(wait) {
					t.Fatal(err)
				}
				time.Sleep(40 * time.Millisecond)
				continue
			}
			result := struct {
				Redir  int `json:"redir-port"`
				TProxy int `json:"tproxy-port"`
			}{-1, -1}
			err = json.NewDecoder(resp.Body).Decode(&result)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 {
				t.Fatal(resp.Status)
			}
			if result.Redir == expected && result.TProxy == 0 {
				return
			}
			if time.Now().After(wait) {
				t.Fatalf("unexpected /configs ports, expected REDIR %d and TPROXY 0: %+v", expected, result)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	patch := func(port int) {
		t.Helper()
		body := fmt.Sprintf(`{"redir-port":%d,"tproxy-port":%d}`, port, tp)
		req, err := http.NewRequest("PATCH", url, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 204 {
			data, _ := io.ReadAll(resp.Body)
			t.Fatalf("PATCH: %s %s", resp.Status, data)
		}
		check(port)
	}
	check(redir)
	acceptedThenClosed(t, endpoint("127.0.0.1", named))
	acceptedThenClosed(t, endpoint("127.0.0.1", redir))
	acceptedThenClosed(t, endpoint("::1", redir))
	if *pfSource != "" {
		target, err := net.ResolveTCPAddr("tcp", *pfSource)
		if err != nil || !target.IP.IsLoopback() || *redirPort == 0 {
			t.Fatal("expected explicit loopback PF rule")
		}
		acceptedThenClosed(t, target.String())
	}
	patch(next)
	acceptedThenClosed(t, endpoint("127.0.0.1", next))
	acceptedThenClosed(t, endpoint("127.0.0.1", named))
	patch(0)
	for _, port := range []int{redir, next} {
		if conn, err := net.DialTimeout("tcp", endpoint("127.0.0.1", port), time.Second); err == nil {
			conn.Close()
			t.Fatalf("REDIR port %d survived removal", port)
		}
	}
	acceptedThenClosed(t, endpoint("127.0.0.1", named))
}

func TestTransparent(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		t.Skip("use named-tproxy-parity.py or android-transparent-parity.py")
	}
	if *original == "" {
		t.Fatal("missing -original")
	}
	for _, item := range []struct{ name, path string }{{"reference", *original}, {"standalone", *standalone}, {"front", *front}} {
		if item.path != "" {
			t.Run(item.name, func(t *testing.T) { verify(t, item.path) })
		}
	}
}
