// Run only in an isolated Android AVD network namespace. The controlling
// process owns a real TUN descriptor and hands a copy to the daemon.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	device     = "caller0"
	configured = "configured0"
	ctl        = "http://127.0.0.1:19090/"
	timeout    = 4 * time.Second
)

var pairs = []struct{ version, source, target string }{
	{"4", "10.237.91.1", "198.18.0.2"},
	{"6", "fd00:27f::1", "fd00:27e::2"},
}

var embedded bool
var managed bool
var redirect bool

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func ip(args ...string) string {
	out, err := exec.Command("/system/bin/ip", args...).CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("ip %v: %v, %s", args, err, out))
	}
	return string(out)
}

func openTun() *os.File {
	channel, err := os.OpenFile("/dev/tun", os.O_RDWR|syscall.O_NONBLOCK, 0)
	check(err)
	req, err := unix.NewIfreq(device)
	check(err)
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	check(unix.IoctlIfreq(int(channel.Fd()), unix.TUNSETIFF, req))
	ip("addr", "add", pairs[0].source+"/30", "dev", device)
	ip("-6", "addr", "add", pairs[1].source+"/126", "dev", device, "nodad")
	ip("link", "set", "dev", device, "mtu", "1500", "up")
	routeToTun(device)
	return channel
}

func routeToTun(name string) {
	for _, p := range pairs {
		// Only the source selected by the probe uses the TUN. The daemon can
		// reach the synthetic peer directly over its isolated Ethernet pair.
		ip("-"+p.version, "route", "add", p.target, "dev", name, "table", "188")
		ip("-"+p.version, "rule", "add", "priority", "300", "from", p.source, "to", p.target, "lookup", "188")
	}
}

func ordinaryPackage() (int, string) {
	// Use the platform XML decoder as an independent source of per-image
	// application IDs. Do not start or send traffic as an installed app.
	list, err := exec.Command("/system/bin/abx2xml", "/data/system/packages.xml", "-").Output()
	check(err)
	decoder := xml.NewDecoder(bytes.NewReader(list))
	for {
		token, err := decoder.Token()
		check(err)
		entry, ok := token.(xml.StartElement)
		if !ok || entry.Name.Local != "package" {
			continue
		}
		var name string
		var id int
		for _, attr := range entry.Attr {
			switch attr.Name.Local {
			case "name":
				name = attr.Value
			case "userId":
				id, err = strconv.Atoi(attr.Value)
				check(err)
			}
		}
		if id >= 10000 && name != "" {
			return id, name
		}
	}
}

// Give the private network a default table like Android's. No more specific
// route in the main table should take priority over the TUN's test routes.
func defaultNetwork(bindInterface bool) {
	for _, link := range []struct{ version, source, prefix string }{
		{"-4", "198.18.0.1", "198.18.0.0/24"},
		{"-6", "fd00:27e::1", "fd00:27e::/64"},
	} {
		ip(link.version, "route", "add", "table", "189", "default", "dev", "proxy0", "src", link.source)
		// Android looks up a root socket bound to an interface before
		// checking default-network marks. Bionic may tag a socket on connect.
		ip(link.version, "rule", "add", "priority", "11000", "iif", "lo", "oif", "proxy0",
			"uidrange", "0-0", "lookup", "189")
		ip(link.version, "rule", "add", "priority", "22000", "fwmark", "0/0xffff", "lookup", "189")
		if !bindInterface {
			// Netd lives outside this namespace. Map any network ID it
			// chose for the daemon's unbound sockets to the test network.
			ip(link.version, "rule", "add", "priority", "23000", "iif", "lo",
				"uidrange", "0-0", "lookup", "189")
		}
		ip(link.version, "route", "del", link.prefix, "dev", "proxy0")
	}
}

// A second policy table inside this namespace models the presence of a
// system VPN. Its UID selector never matches the test sockets.
func systemPolicy(enabled bool) {
	for _, family := range []string{"-4", "-6"} {
		if enabled {
			ip(family, "rule", "add", "priority", "17000", "fwmark", "0/0x20000",
				"uidrange", "9999-9999", "lookup", "190")
			ip(family, "route", "add", "table", "190", "default", "dev", "proxy0")
		} else {
			ip(family, "rule", "del", "priority", "17000")
			ip(family, "route", "del", "table", "190", "default", "dev", "proxy0")
		}
	}
}

func waitVPN(enabled, override bool) {
	expected := "0x20000/0x20000"
	if !override {
		expected = "0x0/0x20000"
	}
	for _, family := range []string{"-4", "-6"} {
		deadline := time.Now().Add(7 * time.Second)
		for {
			rules := ip(family, "rule", "show")
			found := ""
			for _, rule := range strings.Split(rules, "\n") {
				if strings.Contains(rule, "fwmark") && strings.Contains(rule, "goto 9010") {
					found = strings.ReplaceAll(rule, "fwmark 0/", "fwmark 0x0/")
				}
			}
			if strings.Contains(rules, "lookup 188") && ((!enabled && found == "") || (enabled && strings.Contains(found, expected))) {
				break
			}
			if time.Now().After(deadline) {
				panic(fmt.Sprintf("VPN enabled=%v override=%v: %s", enabled, override, rules))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func verifyPolicy(enabled bool, selected map[int]bool) {
	uidRange := regexp.MustCompile(`uidrange (\d+)-(\d+)[^\n]*goto 9010`)
	for _, p := range pairs {
		family := "-" + p.version
		rules := ip(family, "rule", "show")
		if !enabled {
			if strings.Contains(rules, "lookup 188") || strings.Contains(rules, "goto 9010") {
				panic("stale TUN rules: " + rules)
			}
			continue
		}
		routes := ip(family, "route", "show", "table", "188")
		if !strings.Contains(routes, p.target) || !strings.Contains(routes, "dev "+configured) {
			panic("missing peer route: " + routes)
		}
		if strings.Contains(routes, " via ") {
			panic("Android TUN routes must use the device directly: " + routes)
		}
		for uid, include := range selected {
			bypass := false
			for _, match := range uidRange.FindAllStringSubmatch(rules, -1) {
				from, err := strconv.Atoi(match[1])
				check(err)
				to, err := strconv.Atoi(match[2])
				check(err)
				bypass = bypass || (from <= uid && uid <= to)
			}
			if include == bypass {
				panic(fmt.Sprintf("uid %d expected include=%v: %s", uid, include, rules))
			}
		}
	}
}

func verifyRedirect(enabled bool) {
	for _, item := range []struct{ program, table string }{
		{"iptables", "nat"}, {"iptables", "filter"}, {"ip6tables", "nat"}, {"ip6tables", "filter"},
	} {
		data, err := exec.Command("/system/bin/"+item.program, "-t", item.table, "-S").CombinedOutput()
		// Some Android kernels omit IPv6 NAT altogether.
		if item.program == "ip6tables" && item.table == "nat" && err != nil && bytes.Contains(data, []byte("Table does not exist")) {
			continue
		}
		check(err)
		rules := string(data)
		if enabled && item.program == "iptables" && item.table == "nat" {
			if strings.Count(rules, "-A OUTPUT -j mihomo-output") != 1 ||
				strings.Count(rules, "-A mihomo-output ") != 1 ||
				!strings.Contains(rules, "-o "+configured) ||
				!strings.Contains(rules, "-p tcp") ||
				!strings.Contains(rules, "-j REDIRECT --to-ports ") ||
				strings.Contains(rules, "mihomo-prerouting") {
				panic("unexpected redirect rules: " + rules)
			}
		} else if strings.Contains(rules, "mihomo-") {
			panic("unexpected firewall rules: " + rules)
		}
	}
}

func request(method, path string, body any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	check(err)
	req, err := http.NewRequest(method, ctl+path, bytes.NewReader(raw))
	check(err)
	req.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	return response.StatusCode, answer, err
}

func required(method, path string, body any, expected int) []byte {
	code, response, err := request(method, path, body)
	check(err)
	if code != expected {
		panic(fmt.Sprintf("%s %s -> %d, expected %d: %s", method, path, code, expected, response))
	}
	return response
}

func state(enabled bool) {
	var current struct {
		Tun struct {
			Enable bool
			Device string
			MTU    int
			FD     int `json:"file-descriptor"`
		}
	}
	body := required("GET", "configs", nil, 200)
	check(json.Unmarshal(body, &current))
	tun := current.Tun
	fdOK := tun.FD == 3
	if embedded {
		fdOK = tun.FD > 4
	} else if managed {
		fdOK = tun.FD == 0
	}
	if tun.Enable != enabled || (enabled && (!fdOK || tun.Device != configured || tun.MTU != 1600)) {
		panic(fmt.Sprintf("unexpected /configs tun %#v, expected enable=%v", tun, enabled))
	}
	if managed {
		info, err := net.InterfaceByName(configured)
		if !enabled {
			if err == nil {
				panic("daemon left the TUN device open")
			}
			return
		}
		check(err)
		if info.MTU != 1600 || info.Flags&net.FlagUp == 0 {
			panic(fmt.Sprintf("invalid managed interface: %+v", info))
		}
		addresses, err := info.Addrs()
		check(err)
		for _, p := range pairs {
			found := false
			for _, address := range addresses {
				actual, _, err := net.ParseCIDR(address.String())
				check(err)
				found = found || actual.Equal(net.ParseIP(p.source))
			}
			if !found {
				panic(fmt.Sprintf("managed interface missing %s: %+v", p.source, addresses))
			}
		}
		return
	}
	if info, err := net.InterfaceByName(device); err != nil || info.MTU != 1500 {
		panic(fmt.Sprintf("caller interface changed: %v %v", info, err))
	}
	if _, err := net.InterfaceByName(configured); err == nil {
		panic("daemon created an extra TUN device")
	}
}

func traffic(uid int, packageName string) {
	for _, p := range pairs {
		for _, network := range []string{"tcp", "udp"} {
			if !embedded && uid != 0 && os.Getuid() != uid {
				panic(fmt.Sprintf("actor uid changed: %d, expected %d", os.Getuid(), uid))
			}
			dial := net.Dialer{Timeout: timeout}
			source := net.ParseIP(p.source)
			if network == "tcp" {
				dial.LocalAddr = &net.TCPAddr{IP: source}
			} else {
				dial.LocalAddr = &net.UDPAddr{IP: source}
			}
			conn, err := dial.Dial(network+p.version, net.JoinHostPort(p.target, "18080"))
			if err != nil {
				panic(fmt.Sprintf("%s%s dial: %v", network, p.version, err))
			}
			payload := []byte("TUN " + network + " " + p.target)
			check(conn.SetDeadline(time.Now().Add(timeout)))
			_, err = conn.Write(payload)
			check(err)
			reply := make([]byte, 128)
			if network == "tcp" {
				_, err = io.ReadFull(conn, reply[:len(payload)])
				check(err)
				if !bytes.Equal(reply[:len(payload)], payload) {
					panic("TCP payload mismatch")
				}
			} else {
				n, err := conn.Read(reply)
				check(err)
				digest := sha256.Sum256(payload)
				if n != 34 || !bytes.Equal(reply[2:34], digest[:]) {
					panic("UDP digest mismatch")
				}
			}
			var table struct {
				Connections []struct {
					Metadata struct {
						Type          string
						Network       string
						InboundName   string
						InboundIP     string
						SourceIP      string
						SourcePort    string
						DestinationIP string
						UID           int
						Process       string
					}
				}
			}
			check(json.Unmarshal(required("GET", "connections", nil, 200), &table))
			_, port, err := net.SplitHostPort(conn.LocalAddr().String())
			check(err)
			found := false
			for _, row := range table.Connections {
				meta := row.Metadata
				if meta.Network == network && meta.InboundName == "DEFAULT-TUN" && meta.SourceIP == p.source && meta.SourcePort == port && meta.DestinationIP == p.target {
					if redirect && network == "tcp" && p.version == "4" {
						if meta.Type != "Redir" || meta.InboundIP != "127.0.0.1" {
							panic(fmt.Sprintf("expected IPv4 redirect on loopback: %+v", meta))
						}
					} else if meta.Type != "Tun" {
						panic(fmt.Sprintf("expected TUN traffic: %+v", meta))
					}
					if packageName != "" && (meta.UID != uid || meta.Process != packageName) {
						panic(fmt.Sprintf("expected %d/%s in controller metadata: %+v", uid, packageName, meta))
					}
					found = true
				}
			}
			if !found {
				panic(fmt.Sprintf("untracked %s%s TUN traffic: %+v", network, p.version, table))
			}
			check(conn.Close())
		}
	}
}

func denySocket(home string) {
	marker := filepath.Join(home, "deny")
	check(os.WriteFile(marker, nil, 0600))
	dial := net.Dialer{Timeout: timeout, LocalAddr: &net.UDPAddr{IP: net.ParseIP(pairs[0].source)}}
	conn, err := dial.Dial("udp4", net.JoinHostPort(pairs[0].target, "18080"))
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(500 * time.Millisecond)))
	_, err = conn.Write([]byte("rejected socket"))
	check(err)
	if n, err := conn.Read(make([]byte, 128)); err == nil || n != 0 {
		panic("traffic escaped a rejected protect callback")
	}
	check(os.Remove(marker))
}

func main() {
	if os.Args[1] == "actor" {
		runtime.LockOSThread()
		redirect = os.Args[4] == "redirect"
		uid, err := strconv.Atoi(os.Args[2])
		check(err)
		check(syscall.Setuid(uid))
		traffic(uid, os.Args[3])
		return
	}
	home, binary, flavor, mode := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	embedded = mode == "c" || mode == "jni"
	redirect = mode == "redirect"
	monitor := mode == "vpn" || mode == "keep-vpn"
	automatic := mode == "route" || mode == "users" || mode == "exclude-users" || monitor || redirect
	managed = mode == "device" || mode == "gso" || mode == "packages" || automatic
	selected := map[int]bool{0: false, 2000: true, 2001: false, 102000: false, 202000: false}
	var files []*os.File
	if !managed {
		channel := openTun()
		defer channel.Close()
		other, err := os.Open("/dev/null")
		check(err)
		defer other.Close()
		files = []*os.File{channel, other}
	}
	startup := mode != "patch"
	config := map[string]any{
		"mode": "rule", "ipv6": true, "log-level": "info", "find-process-mode": "off",
		"mixed-port":          17898,
		"external-controller": "127.0.0.1:19090",
		"rules":               []string{"IN-TYPE,TUN,DIRECT", "MATCH,REJECT"},
		"tun": map[string]any{"enable": startup, "stack": "gvisor", "device": configured,
			"file-descriptor": 3, "mtu": 1600, "auto-route": false, "auto-detect-interface": false,
			"dns-mode": "disabled", "inet6-address": []string{pairs[1].source + "/126"}},
	}
	exchange := func() { traffic(0, "") }
	if embedded {
		exchange = func() { traffic(12345, "org.mahoro.fixture") }
		config["find-process-mode"] = "always"
		config["rules"] = []string{"PROCESS-NAME,org.mahoro.fixture,DIRECT", "MATCH,REJECT"}
		tun := config["tun"].(map[string]any)
		// A service-provided descriptor takes precedence over the profile.
		tun["enable"], tun["file-descriptor"], tun["auto-route"] = false, 4, true
	} else if managed {
		config["dns"] = map[string]any{"fake-ip-range": pairs[0].source + "/16"}
		tun := config["tun"].(map[string]any)
		tun["file-descriptor"], tun["gso"] = 0, mode == "gso"
		if automatic {
			defaultNetwork(monitor || redirect)
			tun["auto-route"] = true
			tun["iproute2-table-index"] = 188
			tun["route-address"] = []string{pairs[0].target + "/32", pairs[1].target + "/128"}
			if mode == "route" || monitor || redirect {
				tun["include-uid"] = []int{2000}
				if redirect {
					tun["auto-detect-interface"], tun["auto-redirect"] = true, true
				}
				if monitor {
					tun["auto-detect-interface"] = true
					systemPolicy(true)
				}
			} else {
				id, name := ordinaryPackage()
				tun["include-android-user"] = []int{1, 0, 1}
				selected[102000] = true
				selected[id], selected[100000+id] = mode == "users", mode == "users"
				if mode == "users" {
					tun["include-package"] = []string{"android.uid.shell", name, name}
				} else {
					tun["exclude-uid"] = []int{0}
					tun["exclude-package"] = []string{"android.uid.system", name}
					selected[1000], selected[101000], selected[2001] = false, false, true
				}
			}
		}
		if mode == "packages" || automatic {
			config["find-process-mode"] = "strict"
			config["rules"] = []string{"PROCESS-NAME,android.uid.shell,DIRECT", "MATCH,REJECT"}
			exchange = func() {
				if automatic {
					verifyPolicy(true, selected)
				}
				if redirect {
					verifyRedirect(true)
				}
				for _, uid := range []int{2000, 102000} {
					if automatic && !selected[uid] {
						continue
					}
					command := exec.Command(os.Args[0], "actor", strconv.Itoa(uid), "android.uid.shell", mode)
					command.Stdout, command.Stderr = os.Stdout, os.Stderr
					check(command.Run())
				}
			}
		}
	}
	data, err := json.Marshal(config)
	check(err)
	path := filepath.Join(home, "fixture.json")
	check(os.WriteFile(path, data, 0600))
	fallback := filepath.Join(home, "fallback")
	command := exec.Command(binary, "-d", home, "-f", path)
	if mode == "c" {
		command = exec.Command(binary, home, path)
	} else if mode == "jni" {
		command = exec.Command("/system/bin/app_process", "/system/bin", "AndroidCmfaProbe", binary, home, path)
	}
	command.ExtraFiles = files
	command.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+fallback, "HOME="+home, "TMPDIR="+home)
	if monitor {
		command.Env = append(command.Env, "DISABLE_OVERRIDE_ANDROID_VPN="+strconv.FormatBool(mode == "keep-vpn"))
	}
	if mode == "jni" {
		command.Env = append(command.Env, "CLASSPATH="+filepath.Join(filepath.Dir(binary), "probe.jar"))
	}
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	check(command.Start())
	defer func() {
		if embedded {
			check(os.WriteFile(filepath.Join(home, "stop"), nil, 0600))
		} else {
			_ = command.Process.Signal(syscall.SIGTERM)
		}
		finished := make(chan struct{})
		go func() { _ = command.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
			_ = command.Process.Kill()
			<-finished
		}
		if failure := recover(); failure != nil {
			fmt.Fprint(os.Stderr, output.String())
			panic(failure)
		}
		if embedded && (!command.ProcessState.Success() || !bytes.Contains(output.Bytes(), []byte("embedded callbacks and restart passed"))) {
			panic(output.String())
		}
		label := device + "(fd=3)"
		if managed {
			label = configured + "("
		}
		if !embedded && !bytes.Contains(output.Bytes(), []byte("adapter listening at: "+label)) {
			panic(output.String())
		}
		if data, _ := os.ReadFile(fallback); len(data) > 0 {
			panic(string(data))
		}
	}()
	deadline := time.Now().Add(8 * time.Second)
	for {
		code, body, err := request("GET", "configs", nil)
		var current struct {
			Mixed int `json:"mixed-port"`
			Tun   struct{ Enable bool }
		}
		if err == nil && code == 200 && json.Unmarshal(body, &current) == nil && current.Mixed == 17898 && current.Tun.Enable == startup {
			break
		}
		if time.Now().After(deadline) {
			panic(fmt.Sprintf("controller did not apply the initial config: %+v", current))
		}
		time.Sleep(50 * time.Millisecond)
	}
	action := func(enabled bool, fd int) map[string]any {
		return map[string]any{"tun": map[string]any{"enable": enabled, "file-descriptor": fd}}
	}
	if !startup {
		state(false)
		required("PATCH", "configs", action(true, 3), 204)
	}
	state(true)
	if flavor == "go" {
		// The reference publishes /configs before starting its compatible
		// provider and switching the tunnel from Inner to Running.
		time.Sleep(100 * time.Millisecond)
	}
	if managed && !automatic {
		routeToTun(configured)
	}
	if monitor {
		waitVPN(true, mode == "vpn")
		if mode == "vpn" {
			exchange()
		}
		systemPolicy(false)
		waitVPN(false, mode == "vpn")
		exchange()
		systemPolicy(true)
		waitVPN(true, mode == "vpn")
		systemPolicy(false)
		waitVPN(false, mode == "vpn")
	}
	exchange()
	if mode == "cmfa" || embedded {
		required("PATCH", "configs", action(false, 3), 405)
		required("PUT", "configs", map[string]any{"payload": string(data)}, 405)
		state(true)
		if embedded {
			denySocket(home)
		}
		exchange()
	} else {
		if startup {
			required("PUT", "configs?force=true", map[string]any{"payload": string(data)}, 204)
			state(true)
			exchange()
		}
		fd := 3
		if managed {
			fd = 0
		}
		required("PATCH", "configs", action(false, fd), 204)
		state(false)
		if automatic {
			verifyPolicy(false, selected)
		}
		if redirect {
			verifyRedirect(false)
		}
		if !managed && flavor != "go" {
			required("PATCH", "configs", action(true, 4), 204)
			state(false)
			required("PATCH", "configs", action(true, 3), 204)
			state(true)
			exchange()
		}
	}
	fmt.Printf("%s %s: dual-stack TUN TCP and UDP, controller and device ownership\n", flavor, mode)
}
