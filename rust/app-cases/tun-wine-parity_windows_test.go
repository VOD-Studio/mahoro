// Add this file to go test -c alongside tun-platform-parity_test.go only for
// a private Wine prefix with no Wintun driver, in an isolated Linux netns.
package tun_test

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	tun "github.com/metacubex/sing-tun"
)

// These are the same vectors exercised by mahoro-net's route_prefixes tests.
// Computing them here exercises the pinned Windows build without opening an adapter.
func TestWindowsNetworkPlan(t *testing.T) {
	prefix := netip.MustParsePrefix
	addr := netip.MustParseAddr
	v4, v6 := prefix("198.19.253.1/30"), prefix("fd00:4321::1/128")
	opt := tun.Options{Inet4Address: []netip.Prefix{v4}, Inet6Address: []netip.Prefix{v6}}
	if opt.DNSModeOrDefault() != "disabled" {
		t.Fatalf("manual DNS mode: %s", opt.DNSModeOrDefault())
	}
	opt.AutoRoute = true
	if opt.DNSModeOrDefault() != "hijack" || opt.Inet4GatewayAddr() != addr("198.19.253.2") || opt.Inet6GatewayAddr() != v6.Addr() {
		t.Fatalf("unexpected defaults: %s %s %s", opt.DNSModeOrDefault(), opt.Inet4GatewayAddr(), opt.Inet6GatewayAddr())
	}
	if routes, err := opt.BuildAutoRouteRanges(false); err != nil || !reflect.DeepEqual(routes, []netip.Prefix{prefix("0.0.0.0/0"), prefix("::/0")}) {
		t.Fatalf("default routes: %v %v", routes, err)
	}
	if servers, err := opt.DNSServerAddress(); err != nil || !reflect.DeepEqual(servers, []netip.Addr{addr("198.19.253.2")}) {
		t.Fatalf("IPv4-only resolver: %v %v", servers, err)
	}
	opt.Inet6Address = nil
	opt.Inet4RouteAddress = []netip.Prefix{prefix("198.19.253.8/30")}
	opt.Inet4RouteExcludeAddress = []netip.Prefix{prefix("198.19.253.10/31")}
	if routes, err := opt.BuildAutoRouteRanges(false); err != nil || !reflect.DeepEqual(routes, []netip.Prefix{prefix("198.19.253.8/31")}) {
		t.Fatalf("custom routes: %v %v", routes, err)
	}
	opt.Inet4Address = []netip.Prefix{prefix("198.19.253.255/32"), v4}
	opt.Inet6Address = []netip.Prefix{prefix("fd00:4321::1/126")}
	if servers, err := opt.DNSServerAddress(); err != nil || !reflect.DeepEqual(servers, []netip.Addr{addr("fd00:4321::2")}) {
		t.Fatalf("IPv6-only resolver: %v %v", servers, err)
	}
	opt.Inet6Address = []netip.Prefix{prefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")}
	if _, err := opt.DNSServerAddress(); err == nil || err.Error() != "no IPv4 server configured and no usable next address in 198.19.253.255/32 for DNS" {
		t.Fatalf("host-only DNS error: %v", err)
	}
}

func TestMissingWintun(t *testing.T) {
	if err := syscall.NewLazyDLL("ntdll.dll").NewProc("wine_get_version").Find(); err != nil {
		t.Skip("requires Wine without a driver")
	}
	if *original == "" || *build == "" || *frontDoor == "" {
		t.Fatal("supply all three executables")
	}
	for _, dir := range []string{filepath.Join(os.Getenv("WINDIR"), "System32"), filepath.Dir(*original), filepath.Dir(*build), filepath.Dir(*frontDoor)} {
		if _, err := os.Stat(filepath.Join(dir, "wintun.dll")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("requires a private test prefix without wintun.dll in %s", dir)
		}
	}
	for _, c := range []failureCase{
		{name: "manual"},
		{name: "auto-detect", detect: true},
		{name: "auto-route", auto: true},
		{name: "both", auto: true, detect: true},
		{name: "strict", auto: true, strict: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := snapshot(t, *original, c)
			for _, binary := range []string{*build, *frontDoor} {
				if got := snapshot(t, binary, c); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: got %+v, want %+v", binary, got, want)
				}
			}
		})
	}
}

// The Wintun configuration writes each configured family separately. Use
// mixed-order addresses to verify that filtering preserves each family's order.
func TestWindowsDNSFamilies(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	dns := []netip.Addr{addr("fd00:4321::2"), addr("198.19.253.2"), addr("fd00:4321::3")}
	for _, v4 := range []bool{true, false} {
		for _, v6 := range []bool{true, false} {
			opt := tun.Options{DNSServers: dns}
			var want4, want6 []netip.Addr
			if v4 {
				opt.Inet4Address = []netip.Prefix{prefix("198.19.253.1/30")}
				want4 = []netip.Addr{dns[1]}
			}
			if v6 {
				opt.Inet6Address = []netip.Prefix{prefix("fd00:4321::1/126")}
				want6 = []netip.Addr{dns[0], dns[2]}
			}
			if got, err := opt.Inet4DNSAddress(); err != nil || !reflect.DeepEqual(got, want4) {
				t.Fatalf("v4=%v v6=%v IPv4 DNS: got %v %v, want %v", v4, v6, got, err, want4)
			}
			if got, err := opt.Inet6DNSAddress(); err != nil || !reflect.DeepEqual(got, want6) {
				t.Fatalf("v4=%v v6=%v IPv6 DNS: got %v %v, want %v", v4, v6, got, err, want6)
			}
		}
	}
}
