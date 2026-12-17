// Print the Unicode simple-uppercase checksum used by the Rust cipher policy test.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"unicode"
)

func main() {
	if unicode.Version != "17.0.0" {
		log.Fatalf("expected Unicode 17.0.0, got %s", unicode.Version)
	}
	digest := sha256.New()
	for value := rune(0); value <= unicode.MaxRune; value++ {
		if mapped := unicode.ToUpper(value); mapped != value {
			var pair [8]byte
			binary.BigEndian.PutUint32(pair[:4], uint32(value))
			binary.BigEndian.PutUint32(pair[4:], uint32(mapped))
			digest.Write(pair[:])
		}
	}
	fmt.Printf("%x\n", digest.Sum(nil))
}
