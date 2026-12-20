// In-process counterpart to crates/mahoro-rules/examples/rule_lookup.rs.
// Run from the pinned module with go run /absolute/path/to/rule-lookup.go.
package main

import (
	"fmt"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/rules/wrapper"
)

func main() {
	for _, size := range []int{100, 10_000, 100_000} {
		rules := make([]C.RuleWrapper, size)
		for i := range rules {
			domain := fmt.Sprintf("d%d.bench.test", i)
			rules[i] = wrapper.NewRuleWrapper(common.NewDomainSuffix(domain, "DIRECT"))
		}
		for _, target := range []int{0, size / 2, size - 1, size} {
			meta := &C.Metadata{Host: fmt.Sprintf("www.d%d.bench.test", target)}
			n := 4_000_000 / size
			start := time.Now()
			for range n {
				hit := size
				for i, r := range rules {
					if ok, _ := r.Match(meta, C.RuleMatchHelper{}); ok {
						hit = i
						break
					}
				}
				if hit != target {
					panic("wrong rule selected")
				}
			}
			lookup := time.Since(start)
			var hits, misses uint64
			for _, r := range rules {
				hits += r.HitCount()
				misses += r.MissCount()
			}
			fmt.Printf("%d,%d,%d,%d,0,%d,%d\n", size, target, n, lookup.Nanoseconds(), hits, misses)
		}
	}
}
