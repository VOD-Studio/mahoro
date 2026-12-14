// Build this file alone from reference/mihomo with go test -c -o probe
// ../../rust/app-cases/tun-platform-parity_test.go. Run the probe with
// -test.v -original <Go> -build <Rust> -front-door <Rust Front Door>.
// Windows cases use an unsupported inherited descriptor and never load a
// driver. BSD cases run in a disposable guest with only a loopback adapter.
package tun_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

var (
	original  = flag.String("original", "", "pinned Go daemon")
	build     = flag.String("build", "", "Rust daemon")
	frontDoor = flag.String("front-door", "", "Rust Front Door")
)

type failureCase struct {
	name                 string
	auto, detect, strict bool
	fd                   int
}

func (c failureCase) config() map[string]any {
	return map[string]any{
		"enable": true, "stack": "gvisor", "device": "probe42",
		"auto-route": c.auto, "auto-detect-interface": c.detect, "dns-mode": "disabled",
		"strict-route": c.strict, "auto-redirect": true, "file-descriptor": c.fd,
	}
}

func (c failureCase) diagnostic() string {
	if runtime.GOOS == "windows" {
		if c.fd == 0 {
			return "configure tun interface: error loading DLL: wintun.dll"
		}
		return "configure tun interface: invalid argument"
	}
	if c.auto || c.detect {
		return "create NetworkUpdateMonitor: invalid argument"
	}
	return "configure tun interface: invalid argument"
}

func snapshot(t *testing.T, binary string, c failureCase) map[string]any {
	t.Helper()
	home := t.TempDir()
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reserved.Addr().String()
	reserved.Close()
	named := c.config()
	named["name"], named["type"], named["device"] = "NamedTun", "tun", "named42"
	config, err := json.Marshal(map[string]any{
		"external-controller": addr, "tun": c.config(), "listeners": []any{named},
		"rules": []string{"MATCH,REJECT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(home, "process.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	fallback := filepath.Join(home, "fallback.log")
	cmd := exec.Command(binary, "-d", home, "-f", path)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+fallback)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if trace, err := os.ReadFile(fallback); err == nil && len(trace) > 0 {
			t.Errorf("unexpected fallback: %s", trace)
		}
		if t.Failed() {
			log, _ := os.ReadFile(logPath)
			t.Logf("%s: %s", binary, log)
		}
	}()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	request := func(method string, payload []byte) map[string]any {
		req, err := http.NewRequest(method, "http://"+addr+"/configs", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if method != "GET" {
			if resp.StatusCode != 204 {
				t.Fatalf("%s returned %d: %s", method, resp.StatusCode, data)
			}
			return nil
		}
		var body struct{ Tun map[string]any }
		if err := json.Unmarshal(data, &body); err != nil || resp.StatusCode != 200 || body.Tun["enable"] != false {
			t.Fatalf("unexpected controller response: status %d, error %v, TUN %+v", resp.StatusCode, err, body.Tun)
		}
		return body.Tun
	}
	wait := func(count int) {
		end := time.Now().Add(12 * time.Second)
		for time.Now().Before(end) {
			data, _ := os.ReadFile(logPath)
			log := string(data)
			if strings.Count(log, "Start TUN listening error: "+c.diagnostic()) >= count &&
				strings.Contains(log, "Listener NamedTun listen err: "+c.diagnostic()) &&
				strings.Contains(log, "RESTful API listening at:") {
				const warning = "[TUN] get tun name failed for fd 42, fallback to use tun interface name "
				if c.fd > 0 && (strings.Count(log, warning+"probe42") != count || strings.Count(log, warning+"named42") != 1) {
					t.Fatal("expected descriptor-name fallback to the configured device for every listener attempt")
				}
				if c.fd == 0 && strings.Contains(log, "[TUN] get tun name failed for fd ") {
					t.Fatal("unexpected descriptor name lookup")
				}
				if runtime.GOOS == "windows" {
					monitors := strings.Count(log, "[TUN] default interface lost by monitor") +
						strings.Count(log, "[TUN] default interface changed by monitor, => ")
					expected := 0
					if c.auto || c.detect {
						expected = count + 1 // one named listener plus the top-level attempts
					}
					if monitors != expected || strings.Contains(log, "Start Tun interface timeout:") {
						t.Fatalf("monitor starts before driver failures: got %d, want %d without slow retries", monitors, expected)
					}
				}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("missing TUN failure diagnostics for %s", c.name)
	}
	wait(1)
	initial := request("GET", nil)
	request("PATCH", []byte(`{"tun":{"enable":true}}`))
	wait(2)
	retried := request("GET", nil)
	if !reflect.DeepEqual(initial, retried) {
		t.Fatalf("changed after retry: %+v => %+v", initial, retried)
	}
	return initial
}

func TestUnsupportedTun(t *testing.T) {
	if *original == "" {
		t.Fatal("-original is required")
	}
	cases := []failureCase{{name: "descriptor", fd: 42}}
	switch runtime.GOOS {
	case "windows":
		cases = append(cases,
			failureCase{name: "descriptor-detect", detect: true, fd: 42},
			failureCase{name: "descriptor-route", auto: true, fd: 42},
			failureCase{name: "descriptor-both", auto: true, detect: true, fd: 42})
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		cases = append(cases, failureCase{name: "manual"}, failureCase{name: "route", auto: true}, failureCase{name: "detect", detect: true})
	default:
		t.Skip("requires Windows or a BSD guest")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := snapshot(t, *original, c)
			for _, binary := range []string{*build, *frontDoor} {
				if binary == "" {
					continue
				}
				if got := snapshot(t, binary, c); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: got %+v, want %+v", binary, got, want)
				}
			}
		})
	}
}
