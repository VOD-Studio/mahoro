// Verify a named Rust listener's close control using the pinned Go packet
// cipher and the local test account. Only the fixed-size headers are used.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"

	"github.com/enfein/mieru/v3/pkg/cipher"
)

const (
	openRequest    = 2
	closeRequest   = 4
	metadataLength = 32
)

type capture struct {
	Open     []byte
	Received [][]byte
}

func control(header []byte, kind byte) uint32 {
	if len(header) != cipher.DefaultNonceSize+metadataLength+cipher.DefaultOverhead {
		return 0
	}
	password := cipher.HashPassword([]byte("local-fixture-password"), []byte("outbound-fixture"))
	_, metadata, err := cipher.TryDecrypt(header, password, true)
	if err != nil || len(metadata) != metadataLength || metadata[0] != kind || metadata[14] != 0 {
		return 0
	}
	return binary.BigEndian.Uint32(metadata[6:10])
}

func main() {
	var packets capture
	if err := json.NewDecoder(os.Stdin).Decode(&packets); err != nil {
		panic(err)
	}
	id := control(packets.Open, openRequest)
	if id == 0 {
		panic("missing fixture open control")
	}
	for _, header := range packets.Received {
		if control(header, closeRequest) == id {
			fmt.Println("matching close")
			return
		}
	}
	panic("missing close for the live fixture session")
}
