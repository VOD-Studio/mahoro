// The parent negotiates and primes the sockets. Keep startup, setup and teardown
// outside both the in-process timer and the parent's process CPU snapshots.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const block = 256 << 10 // same send size as loopback-load

type result struct {
	Bytes int           `json:"bytes"`
	CRC   uint32        `json:"crc32c"`
	Time  time.Duration `json:"elapsed_ns"`
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func socket(arg string) net.Conn {
	fd, err := strconv.Atoi(arg)
	check(err)
	f := os.NewFile(uintptr(fd), "tcp")
	c, err := net.FileConn(f)
	check(err)
	check(f.Close())
	check(c.SetDeadline(time.Now().Add(20 * time.Second)))
	return c
}

func barrier() {
	var b [1]byte
	_, err := io.ReadFull(os.Stdin, b[:])
	check(err)
}

func main() {
	mib := flag.Int("mib", 1, "MiB per stream")
	slow := flag.Bool("slow", false, "pause the receiver, then drain one block at a time")
	flag.Parse()
	streams := make([]result, flag.NArg()/2)
	var ready, done sync.WaitGroup
	ready.Add(2 * len(streams))
	done.Add(2 * len(streams))
	start := make(chan struct{})
	var epoch time.Time
	table := crc32.MakeTable(crc32.Castagnoli)
	for i := range streams {
		sender, receiver := socket(flag.Arg(2*i)), socket(flag.Arg(2*i+1))
		defer sender.Close()
		defer receiver.Close()
		src := make([]byte, block)
		random := rand.NewPCG(uint64(i+1), 17)
		for j := 0; j < len(src); j += 8 {
			binary.LittleEndian.PutUint64(src[j:], random.Uint64())
		}
		want := bytes.Clone(src)
		got := make([]byte, block)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			for seq := range *mib * 4 {
				binary.LittleEndian.PutUint64(src, uint64(seq))
				n, err := sender.Write(src)
				check(err)
				if n != block {
					panic(io.ErrShortWrite)
				}
			}
		}()
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			if *slow {
				time.Sleep(30 * time.Millisecond)
			}
			var crc uint32
			for seq := range *mib * 4 {
				if *slow {
					time.Sleep(time.Millisecond)
				}
				_, err := io.ReadFull(receiver, got)
				check(err)
				binary.LittleEndian.PutUint64(want, uint64(seq))
				if !bytes.Equal(want, got) {
					panic(fmt.Sprintf("stream %d block %d differs", i, seq))
				}
				crc = crc32.Update(crc, table, got)
			}
			streams[i] = result{*mib << 20, crc, time.Since(epoch)}
		}()
	}
	ready.Wait()
	fmt.Println("ready")
	barrier()
	epoch = time.Now()
	close(start)
	done.Wait()
	fmt.Println("done")
	barrier()
	check(json.NewEncoder(os.Stdout).Encode(streams))
}
