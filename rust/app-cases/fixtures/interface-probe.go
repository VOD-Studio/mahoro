package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"

	"github.com/metacubex/mihomo/component/iface"
)

func main() {
	table, err := iface.Interfaces()
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"lo", "match-wide", "match-narrow", "match-down", "down-peer", "absent"} {
		item, err := iface.ResolveInterface(name)
		if err != nil {
			fmt.Printf("name %s %s\n", name, err)
			continue
		}
		if item != table[name] {
			panic("lookup changed the cached interface")
		}
		addresses := make([]string, 0, len(item.Addresses))
		for _, address := range item.Addresses {
			addresses = append(addresses, address.String())
		}
		slices.Sort(addresses)
		fmt.Printf("name %s %d %d %t %x %v\n", name, item.Index, item.MTU,
			item.Flags&net.FlagUp != 0, []byte(item.HardwareAddr), addresses)
	}
	for _, value := range []string{"10.23.0.73", "10.23.0.86", "10.23.0.80", "10.23.0.2",
		"2001:db8:1::1", "2001:db8:1::fe", "192.0.2.77", "192.0.2.42", "::1"} {
		address := netip.MustParseAddr(value)
		item, err := iface.ResolveInterfaceByAddr(address)
		if err != nil {
			fmt.Printf("route %s %s\n", value, err)
		} else {
			fmt.Printf("route %s %s\n", value, item.Name)
		}
		local, err := iface.IsLocalIp(address)
		if err != nil {
			panic(err)
		}
		fmt.Printf("local %s %t\n", value, local)
	}
	wide, err := iface.ResolveInterface("match-wide")
	if err != nil {
		panic(err)
	}
	for _, selection := range []struct {
		ipv6 bool
		addr string
	}{{false, ""}, {false, "10.10.0.5"}, {false, "169.254.23.78"},
		{true, ""}, {true, "fe80::cafe"}, {true, "2001:db8:2::88"}} {
		var destination netip.Addr
		if selection.addr != "" {
			destination = netip.MustParseAddr(selection.addr)
		}
		var prefix netip.Prefix
		if selection.ipv6 {
			prefix, err = wide.PickIPv6Addr(destination)
		} else {
			prefix, err = wide.PickIPv4Addr(destination)
		}
		if err != nil {
			fmt.Printf("pick %t %s %s\n", selection.ipv6, selection.addr, err)
		} else {
			fmt.Printf("pick %t %s %s\n", selection.ipv6, selection.addr, prefix)
		}
	}
	narrow, err := iface.ResolveInterface("match-narrow")
	if err != nil {
		panic(err)
	}
	_, err = narrow.PickIPv6Addr(netip.Addr{})
	fmt.Printf("missing %s\n", err)

	changeAddress("add")
	defer changeAddress("del")
	changed := netip.MustParseAddr("198.51.100.4")
	for _, flush := range []bool{false, true} {
		if flush {
			iface.FlushCache()
		}
		local, err := iface.IsLocalIp(changed)
		if err != nil {
			panic(err)
		}
		fmt.Printf("cache %t %t\n", flush, local)
	}
}

func changeAddress(action string) {
	command := exec.Command("ip", "addr", action, "198.51.100.4/24", "dev", "match-wide")
	if output, err := command.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("ip: %s: %s", err, output))
	}
}
