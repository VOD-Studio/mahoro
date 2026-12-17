// Records the deterministic SSR tool results and random append's length contract.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/ssr/tools"
)

func vector(seed []byte, length string) {
	var random tools.XorShift128Plus
	if length == "-" {
		random.InitFromBin(seed)
	} else {
		n, err := strconv.Atoi(length)
		if err != nil {
			panic(err)
		}
		random.InitFromBinAndLength(bytes.Clone(seed), n)
	}
	encoded := hex.EncodeToString(seed)
	values := make([]string, 8)
	for i := range values {
		values[i] = fmt.Sprintf("%016x", random.Next())
	}
	fmt.Printf("shift %s %s %s\n", encoded, length, strings.Join(values, " "))
}

func main() {
	seeds := make([][]byte, 0, 9)
	for _, size := range []int{16, 17, 20, 24, 32, 40, 64} {
		seed := make([]byte, size)
		for i := range seed {
			seed[i] = byte(i*71 + 3)
		}
		seeds = append(seeds, seed)
	}
	seeds = append(seeds, make([]byte, 16), bytes.Repeat([]byte{255}, 16))
	for _, seed := range seeds {
		vector(seed, "-")
		for _, length := range []string{"0", "1", "256", "400", "1440", "2800", "65535"} {
			vector(seed, length)
		}
	}
	prefix := []byte{0, 0x42, 0xff}
	for _, length := range []int{0, 1, 8, 128, 1024} {
		var buffer bytes.Buffer
		buffer.Write(prefix)
		tools.AppendRandBytes(&buffer, length)
		fmt.Printf("append %d %d %x\n", length, buffer.Len(), buffer.Bytes()[:len(prefix)])
	}
}
