package main

import (
	"errors"
	"fmt"

	"github.com/metacubex/mihomo/common/singleflight"
)

func main() {
	var upstream singleflight.Group[int]
	release := make(chan struct{})
	first := upstream.DoChan("host", func() (int, error) {
		<-release
		return 1, nil
	})
	joined := upstream.DoChan("host", func() (int, error) {
		panic("duplicate upstream request")
	})
	other := <-upstream.DoChan("other", func() (int, error) { return 2, nil })
	check(other.Val == 2 && other.Err == nil && !other.Shared, "independent key")
	upstream.Reset()
	newGeneration := <-upstream.DoChan("host", func() (int, error) { return 3, nil })
	check(newGeneration.Val == 3 && newGeneration.Err == nil && !newGeneration.Shared, "reset")
	close(release)
	for _, result := range []singleflight.Result[int]{<-first, <-joined} {
		check(result.Val == 1 && result.Err == nil && result.Shared, "shared earlier result")
	}

	failure := errors.New("database unavailable")
	matchers := singleflight.Group[int]{StoreResult: true}
	_, err, _ := matchers.Do("country", func() (int, error) { return 0, failure })
	check(err == failure, "initial matcher failure")
	_, err, shared := matchers.Do("country", func() (int, error) { panic("duplicate matcher load") })
	check(err == failure && shared, "retained matcher failure")
	matchers.Forget("country")
	value, err, _ := matchers.Do("country", func() (int, error) { return 7, nil })
	check(value == 7 && err == nil, "invalidated matcher")
	fmt.Println("pinned singleflight outcomes: 6/6")
}

func check(ok bool, caseName string) {
	if !ok {
		panic(caseName)
	}
}
