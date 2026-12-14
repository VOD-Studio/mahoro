// Compare the pinned Android CMFA DNS hooks with the two Mahoro embedding APIs.
// Run in a private network namespace with only the loopback interface enabled.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	M "github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

const listen = "127.0.0.1:19553"
const suffix = ".system.mahoro.test."

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func require(ok bool, detail any) {
	if !ok {
		panic(fmt.Sprint(detail))
	}
}

type traces struct {
	sync.Mutex
	dns  []string
	http []string
}

func (t *traces) reply(q *D.Msg, id byte, network string) *D.Msg {
	question := q.Question[0]
	response := new(D.Msg).SetReply(q)
	response.RecursionAvailable = true
	if id != 43 {
		t.Lock()
		t.dns = append(t.dns, fmt.Sprintf("%d %s %s", id, network, question.Name))
		t.Unlock()
	}
	if network == "udp" && question.Name == "truncated"+suffix {
		response.Truncated = true
		return response
	}
	hdr := D.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: D.ClassINET, Ttl: 180}
	if question.Qtype == D.TypeAAAA {
		response.Answer = []D.RR{&D.AAAA{Hdr: hdr, AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%d", id))}}
	} else {
		response.Answer = []D.RR{&D.A{Hdr: hdr, A: net.IPv4(192, 0, 2, id)}}
	}
	return response
}

func (t *traces) nameserver(host string, id byte) string {
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	check(err)
	packet, err := net.ListenPacket("udp", listener.Addr().String())
	check(err)
	handler := D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		check(w.WriteMsg(t.reply(q, id, w.RemoteAddr().Network())))
	})
	go func() { check((&D.Server{Listener: listener, Handler: handler}).ActivateAndServe()) }()
	go func() { check((&D.Server{PacketConn: packet, Handler: handler}).ActivateAndServe()) }()
	return listener.Addr().String()
}

func (t *traces) httpserver() string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	go func() {
		check(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require(r.Method == "GET" && r.URL.Path == "/dns-query", r.URL.Path)
			data, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			check(err)
			var q D.Msg
			check(q.Unpack(data))
			t.Lock()
			t.http = append(t.http, r.RemoteAddr)
			t.Unlock()
			wire, err := t.reply(&q, 43, "http").Pack()
			check(err)
			w.Header().Set("Content-Type", "application/dns-message")
			_, err = w.Write(wire)
			check(err)
		})))
	}()
	return "http://" + listener.Addr().String() + "/dns-query"
}

type exchange func(*D.Msg) (*D.Msg, error)

func reference(address, first, second string) (func(string), exchange) {
	resolver.DisableIPv6 = false
	M.UpdateSystemDNS([]string{first})
	rs := M.NewResolver(M.Config{
		Main:   []M.NameServer{{Net: "https", Addr: address}},
		Policy: []M.Policy{{Domain: "+" + strings.TrimSuffix(suffix, "."), NameServers: []M.NameServer{{Net: "system"}}}},
		IPv6:   true,
	})
	resolver.DefaultResolver = rs
	return func(action string) {
			switch action {
			case "replace":
				M.UpdateSystemDNS([]string{second})
			case "clear":
				M.UpdateSystemDNS(nil)
			case "flush":
				M.FlushCacheWithDefaultResolver()
				// Both reset operations are dispatched on separate Go goroutines.
				time.Sleep(150 * time.Millisecond)
			}
		}, func(q *D.Msg) (*D.Msg, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			return rs.ExchangeContext(ctx, q)
		}
}

func embedded(home, mode, binary, address, first, second string) (func(string), exchange) {
	cfg := map[string]any{
		"mode": "rule", "ipv6": true, "log-level": "silent", "find-process-mode": "off", "rules": []string{"MATCH,DIRECT"},
		"tun": map[string]any{"stack": "gvisor", "device": "cmfadns0", "mtu": 1500, "dns-mode": "disabled"},
		"dns": map[string]any{"enable": true, "listen": listen, "ipv6": true, "enhanced-mode": "redir-host",
			"default-nameserver": []string{"system"}, "nameserver": []string{address},
			"nameserver-policy": map[string]any{"+" + strings.TrimSuffix(suffix, "."): "system"}},
	}
	data, err := json.Marshal(cfg)
	check(err)
	path := filepath.Join(home, "fixture.json")
	check(os.WriteFile(path, data, 0600))
	tun, err := os.OpenFile("/dev/tun", os.O_RDWR|syscall.O_NONBLOCK, 0)
	check(err)
	defer tun.Close()
	request, err := unix.NewIfreq("cmfadns0")
	check(err)
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	check(unix.IoctlIfreq(int(tun.Fd()), unix.TUNSETIFF, request))
	check(exec.Command("/system/bin/ip", "link", "set", "dev", "cmfadns0", "up").Run())
	cmd := exec.Command(binary, home, path, first, second)
	if mode == "jni" {
		cmd = exec.Command("/system/bin/app_process", "/system/bin", "AndroidDnsProbe", binary, home, path, first, second)
	}
	cmd.ExtraFiles = []*os.File{tun}
	cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+home, "CLASSPATH="+filepath.Join(filepath.Dir(binary), "dns.jar"))
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	check(err)
	output, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	scanner := bufio.NewScanner(output)
	next := func() {
		for scanner.Scan() {
			if scanner.Text() == "ok" {
				return
			}
			fmt.Fprintln(os.Stderr, scanner.Text())
		}
		check(scanner.Err())
		check(cmd.Wait())
		panic("embedded host exited before acknowledgement")
	}
	next()
	return func(action string) {
			_, err := io.WriteString(input, action+"\n")
			check(err)
			next()
			if action == "stop" {
				check(cmd.Wait())
			}
		}, func(q *D.Msg) (*D.Msg, error) {
			message, _, err := (&D.Client{Timeout: 4 * time.Second}).Exchange(q, listen)
			return message, err
		}
}

func main() {
	home, mode, binary := os.Args[1], os.Args[2], os.Args[3]
	var trace traces
	first := trace.nameserver("127.0.0.1", 41)
	second := trace.nameserver("::1", 42)
	address := trace.httpserver()
	var act func(string)
	var send exchange
	if mode == "go" {
		act, send = reference(address, first, second)
	} else {
		act, send = embedded(home, mode, binary, address, first, second)
	}
	query := func(name string, kind uint16, want string) {
		msg, err := send(new(D.Msg).SetQuestion(name, kind))
		if want == "" {
			require((mode == "go" && err != nil) || (err == nil && msg != nil && msg.Rcode == D.RcodeServerFailure), fmt.Sprintf("expected no resolver for %s, got %v %v", name, msg, err))
			return
		}
		check(err)
		require(msg != nil && msg.Rcode == D.RcodeSuccess && len(msg.Answer) == 1 && strings.HasSuffix(msg.Answer[0].String(), "\t"+want), fmt.Sprintf("%s expected %s, got %v", name, want, msg))
	}
	query("cached"+suffix, D.TypeA, "192.0.2.41")
	query("first.http.mahoro.test.", D.TypeA, "192.0.2.43")
	act("replace")
	query("cached"+suffix, D.TypeA, "192.0.2.41")
	query("fresh"+suffix, D.TypeAAAA, "2001:db8::42")
	query("truncated"+suffix, D.TypeA, "192.0.2.42")
	query("second.http.mahoro.test.", D.TypeA, "192.0.2.43")
	act("flush")
	query("cached"+suffix, D.TypeA, "192.0.2.42")
	query("first.http.mahoro.test.", D.TypeA, "192.0.2.43")
	act("clear")
	query("empty"+suffix, D.TypeA, "")
	act("stop")
	trace.Lock()
	defer trace.Unlock()
	expected := []string{"41 udp cached" + suffix, "42 udp fresh" + suffix, "42 udp truncated" + suffix, "42 tcp truncated" + suffix, "42 udp cached" + suffix}
	require(slices.Equal(trace.dns, expected), trace.dns)
	require(len(trace.http) == 3 && trace.http[0] == trace.http[1] && trace.http[1] != trace.http[2], trace.http)
	fmt.Println(mode + ": IPv4 to IPv6 replacement, cache preservation, TCP retry, cache refresh, HTTP pool reset and empty system list passed")
}
