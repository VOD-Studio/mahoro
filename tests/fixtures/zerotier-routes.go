// Record route choices, controller errors, and automatic subscriptions without a live network.
package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"

	zt "github.com/metacubex/zerotier-go"
	"github.com/metacubex/zerotier-go/iplink"
)

type sink map[zt.MulticastGroup]bool

func (s sink) Address() zt.Address                            { return zt.NewAddress(0x1020304050) }
func (s sink) SendFrame(uint64, zt.MAC, uint16, []byte) error { panic("unexpected frame") }
func (s sink) SubscribeMulticast(_ uint64, group zt.MulticastGroup) error {
	s[group] = true
	return nil
}
func (s sink) UnsubscribeMulticast(_ uint64, group zt.MulticastGroup) error {
	delete(s, group)
	return nil
}

func main() {
	const nid = uint64(0x0102030405060708)
	assigned := []string{"192.0.2.10/24", "198.51.100.10/24", "192.0.2.10/24", "2001:db8:2::23/64", "2001:db8:1::4/64", "10.64.0.0/31"}
	destinations := []string{"203.0.113.7", "203.0.113.99", "::ffff:203.0.113.99", "9.0.0.1", "192.0.2.77", "198.51.100.33", "192.0.2.255", "10.64.0.1", "255.255.255.255", "224.0.0.1", "ff01::1", "ff02::1", "ff00::1", "ff22::1", "ff32::1", "ff72::1", "ff85::1", "ff1f::1", "2001:db8:1::1", "2001:db8:3::100", "::1"}
	// Configuration order matters on route ties. Keep redundant subnets,
	// self routes, mapped gateways and unusable routes in the input.
	routes := []struct {
		Target, Via string
		Metric      uint16
	}{
		{"203.0.113.0/24", "192.0.2.3", 50},
		{"203.0.113.0/24", "::ffff:198.51.100.1", 10},
		{"203.0.113.0/24", "192.0.2.1", 10},
		{"203.0.113.0/27", "192.0.2.55", 100},
		{"198.51.100.0/24", "192.0.2.1", 1},
		{"2001:db8:3::/64", "2001:db8:1::10", 5},
		{"9.0.0.0/8", "127.0.0.1", 2},
		{"9.0.0.0/8", "192.0.2.10", 2},
		{"9.0.0.0/8", "224.0.0.1", 2},
		{"9.0.0.0/8", "2001:db8::1", 1},
		{"10.64.0.0/16", "0.0.0.0", 0},
	}
	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(routes); err != nil {
		panic(err)
	}
	for i, addresses := range [][]string{assigned, assigned[0:1], assigned[3:5], {}, {"0.0.0.0/32"}, {"ff02::1/64"}, {"239.0.0.1/32"}} {
		for _, flags := range []uint64{0, zt.NetworkConfigFlagEnableBroadcast} {
			for _, limit := range []uint32{0, 32} {
				// Invalid assignments fail before any policy flags are read.
				if i >= 3 && (flags != 0 || limit != 0) {
					continue
				}
				sender := sink{}
				link, err := iplink.New(nid, sender)
				if err != nil {
					panic(err)
				}
				cfg := zt.NetworkConfigData{NetworkID: nid, Flags: flags, MulticastLimit: limit}
				for _, a := range addresses {
					cfg.Assigned = append(cfg.Assigned, netip.MustParsePrefix(a))
				}
				for _, r := range routes {
					cfg.Routes = append(cfg.Routes, zt.NetworkRoute{Target: netip.MustParsePrefix(r.Target), Via: netip.MustParseAddr(r.Via), Metric: r.Metric})
				}
				result := ""
				if err := link.ApplyNetworkConfig(cfg); err != nil {
					result = err.Error()
				}
				groups := []uint64{}
				for g := range sender {
					if g.ADI != 0 {
						panic("unexpected ADI")
					}
					groups = append(groups, g.MAC.Uint64())
				}
				sort.Slice(groups, func(i, j int) bool { return groups[i] < groups[j] })
				answers := map[string]string{}
				for _, dest := range destinations {
					ip := netip.MustParseAddr(dest)
					src, err := link.SourceFor(ip)
					if fmt.Sprint(link.ValidateDestination(ip)) != fmt.Sprint(err) {
						panic(dest)
					}
					if err == nil {
						answers[dest] = src.String()
					} else {
						answers[dest] = err.Error()
					}
				}
				if err := out.Encode([]any{addresses, flags, limit, result, groups, answers}); err != nil {
					panic(err)
				}
			}
		}
	}
}
