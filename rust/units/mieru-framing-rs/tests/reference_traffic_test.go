// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"fmt"
	"testing"

	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func TestMahoroMieruTrafficPatterns(t *testing.T) {
	for _, seed := range []int32{-2147483648, -7, 0, 1, 42, 999999, 2147483647} {
		for _, unlock := range []bool{false, true} {
			for _, custom := range []bool{false, true} {
				input := &appctlpb.TrafficPattern{Seed: proto.Int32(seed), UnlockAll: proto.Bool(unlock)}
				if custom {
					input.TcpFragment = &appctlpb.TCPFragment{Enable: proto.Bool(true), MaxSleepMs: proto.Int32(0)}
					input.Nonce = &appctlpb.NoncePattern{Type: appctlpb.NonceType_NONCE_TYPE_FIXED.Enum(), CustomHexStrings: []string{"fab3", "000102"}, MaxLen: proto.Int32(2)}
					input.Padding = &appctlpb.PaddingPattern{MaxEndPaddingLen: proto.Int32(5)}
					input.LowEntropy = &appctlpb.LowEntropyPattern{Mode: appctlpb.LowEntropyMode_LOW_ENTROPY_MODE_48.Enum()}
				}
				cfg, err := trafficpattern.NewConfig(input)
				if err != nil {
					t.Fatal(err)
				}
				e := cfg.Effective()
				fmt.Printf("TRAFFIC %s %t %d %d %t %d %d %d %d %d %d\n", trafficpattern.Encode(input), e.TcpFragment.GetEnable(), e.TcpFragment.GetMaxSleepMs(), e.Nonce.GetType(), e.Nonce.GetApplyToAllUDPPacket(), e.Nonce.GetMinLen(), e.Nonce.GetMaxLen(), e.Padding.GetMaxMiddlePaddingLen(), e.Padding.GetMaxEndPaddingLen(), e.LowEntropy.GetMode(), e.LowEntropy.GetMaskRotation())
			}
		}
	}
}
