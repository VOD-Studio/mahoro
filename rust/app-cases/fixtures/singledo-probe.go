package main

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/singledo"
)

func result(value string) func() (string, error) {
	return func() (string, error) { return value, nil }
}

func main() {
	single := singledo.NewSingle[string](time.Second)
	started := make(chan struct{})
	release := make(chan struct{})
	results := make(chan bool, 5)
	var followers sync.WaitGroup
	go func() {
		value, _, shared := single.Do(func() (string, error) {
			close(started)
			<-release
			return "old", nil
		})
		if value != "old" {
			panic(value)
		}
		results <- shared
	}()
	<-started
	for i := 0; i < 4; i++ {
		followers.Add(1)
		go func() {
			followers.Done()
			value, _, shared := single.Do(result("unexpected"))
			if value != "old" {
				panic(value)
			}
			results <- shared
		}()
	}
	followers.Wait()
	close(release)
	sharedCount := 0
	for i := 0; i < 5; i++ {
		if <-results {
			sharedCount++
		}
	}
	fmt.Printf("coalesce: old leaders=%d shared=%d\n", 5-sharedCount, sharedCount)

	withErrors := singledo.NewSingle[string](200 * time.Millisecond)
	withErrors.Do(func() (string, error) { return "partial", errors.New("failure") })
	value, err, shared := withErrors.Do(result("unexpected"))
	fmt.Printf("cached-error: %s, %s; shared=%t\n", value, err, shared)
	time.Sleep(210 * time.Millisecond)
	value, _, shared = withErrors.Do(result("fresh"))
	fmt.Printf("expired: %s; shared=%t\n", value, shared)

	zero := singledo.NewSingle[string](0)
	zero.Do(result("first"))
	value, _, shared = zero.Do(result("second"))
	fmt.Printf("zero-window: %s; shared=%t\n", value, shared)

	single.Reset()
	started = make(chan struct{})
	release = make(chan struct{})
	old := make(chan string)
	go func() {
		value, _, _ := single.Do(func() (string, error) {
			close(started)
			<-release
			return "old", nil
		})
		old <- value
	}()
	<-started
	single.Reset()
	newValue, _, _ := single.Do(result("new"))
	close(release)
	oldValue := <-old
	value, _, shared = single.Do(result("unexpected"))
	fmt.Printf("inflight-reset: %s, %s, %s; shared=%t\n", oldValue, newValue, value, shared)
	single.Reset()
	value, _, shared = single.Do(result("next"))
	fmt.Printf("reset: %s; shared=%t\n", value, shared)
}
