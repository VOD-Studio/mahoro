package protocol

import (
	"fmt"
	"testing"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

func TestMahoroMieruLowEntropy(t *testing.T) {
	for _, mode := range []appctlpb.LowEntropyMode{1, 2, 3, 4} {
		for _, rotation := range []appctlpb.LowEntropyMaskRotation{0, 1, 7, 15, 16, 128, 240} {
			for _, polarity := range []uint8{0, 1} {
				plain := []byte("Mieru partial chunk:\x00\xff\xc2")
				mask := uint32(0xa53c5ac3)
				for bits := 0; bits < 4*(int(mode)-1); bits++ {
					mask |= mask + 1
				}
				data, err := encodeLowEntropyPayloadWithPaddingBit(plain, mode, mask, rotation, polarity)
				if err != nil {
					t.Fatal(err)
				}
				fmt.Printf("LOW_ENTROPY %d %d %d %08x %x %x\n", mode, rotation, polarity, mask, plain, data)
			}
		}
	}
}
