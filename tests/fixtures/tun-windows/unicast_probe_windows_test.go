// Use a Go overlay to add this file as component/dialer/unicast_probe_windows_test.go
// to the pinned reference. Run go test -overlay overlay.json -run ^TestWindowsUnicastProbe$
// ./component/dialer. All sockets remain unconnected.
package dialer

import (
	"context"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

type unconnectedSocket syscall.Handle

func (s unconnectedSocket) Control(f func(uintptr)) error  { f(uintptr(s)); return nil }
func (s unconnectedSocket) Read(func(uintptr) bool) error  { panic("unexpected read") }
func (s unconnectedSocket) Write(func(uintptr) bool) error { panic("unexpected write") }

func TestWindowsUnicastProbe(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	probed := 0
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		hasIPv4 := false
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range addrs {
			p, e := netip.ParsePrefix(addr.String())
			if e == nil && p.Addr().Is4() {
				hasIPv4 = true
			}
		}
		if !hasIPv4 {
			continue
		}
		for _, probe := range []struct {
			family, kind int
			network      string
		}{
			{syscall.AF_INET, syscall.SOCK_STREAM, "tcp4"},
			{syscall.AF_INET, syscall.SOCK_DGRAM, "udp4"},
			{syscall.AF_INET6, syscall.SOCK_DGRAM, "udp6"},
		} {
			fd, err := syscall.Socket(probe.family, probe.kind, 0)
			if err != nil {
				t.Fatal(err)
			}
			if probe.family == syscall.AF_INET6 {
				if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
					t.Fatal(err)
				}
			}
			only6, errOnly6 := syscall.GetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
			bind6err := bind6(fd, iface.Index)
			bind4err := bind4(fd, iface.Index)
			selected, errRead := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, IP_UNICAST_IF)
			actual := bindControl(iface.Index, netip.MustParseAddrPort("198.19.253.2:53"))(context.Background(), probe.network, "", unconnectedSocket(fd))
			t.Logf("loopback=%t index=%d protocol=%s v6only=%v/%v bind6=%v bind4=%v read4=%d/%v applied=%v", iface.Flags&net.FlagLoopback != 0, iface.Index, probe.network, only6, errOnly6, bind6err, bind4err, selected, errRead, actual)
			expectSuccess := bind4err == nil || (probe.network == "udp6" && bind6err == nil)
			if (actual == nil) != expectSuccess {
				t.Errorf("unexpected %s bind result: %v", probe.network, actual)
			}
			if bind4err == nil && (errRead != nil || (selected != iface.Index && uint32(selected) != bits.ReverseBytes32(uint32(iface.Index)))) {
				t.Errorf("unexpected %s IP_UNICAST_IF: %d, error %v", probe.network, selected, errRead)
			}
			probed++
			if err := syscall.Closesocket(fd); err != nil {
				t.Fatal(err)
			}
		}
	}
	if probed == 0 {
		t.Fatal("no IPv4 interface found")
	}
}
