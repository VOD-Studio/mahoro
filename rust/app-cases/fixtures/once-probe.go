// Run against the pinned Mihomo checkout to characterize once-only initialization and reset.
package main

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/once"
)

func main() {
	var calls atomic.Int32
	value := once.OnceValue(func() int32 { return calls.Add(1) })
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			if got := value(); got != 1 {
				panic(got)
			}
		})
	}
	workers.Wait()
	fmt.Println("shared value:", calls.Load())

	var marker sync.Once
	fmt.Println("before initialization:", once.Done(&marker))
	marker.Do(func() { calls.Add(1) })
	marker.Do(func() { calls.Add(1) })
	fmt.Println("after initialization:", once.Done(&marker), calls.Load())
	once.Reset(&marker)
	fmt.Println("after reset:", once.Done(&marker))
	marker.Do(func() { calls.Add(1) })
	fmt.Println("new initialization:", once.Done(&marker), calls.Load())
}
