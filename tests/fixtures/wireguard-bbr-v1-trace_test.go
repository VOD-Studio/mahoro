// This test is overlaid onto the mipstack module pinned by reference/mihomo.
package mipstack

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMahoroWireGuardBbrV1Trace(t *testing.T) {
	trace, err := os.Open(os.Getenv("MAHORO_BBR_V1_TRACE"))
	if err != nil {
		t.Fatal(err)
	}
	defer trace.Close()

	controller := newBBRCongestionControl()
	controller.cycleRandom = 3
	const rtt = 100 * time.Millisecond
	state := &CongestionState{
		CongestionWindow: 10_000, SlowStartThreshold: tcpMaximumScaledWindow,
		MaximumSegmentSize: 1000, SmoothedRTT: rtt,
	}
	start := time.Unix(100, 0)
	controller.HandleCongestionEvent(&CongestionEvent{
		Type: CongestionEventInitialize, Time: start, State: state,
	})
	scan := bufio.NewScanner(trace)
	for scan.Scan() {
		line := scan.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		var milliseconds, limited int
		var acked, flight, window, threshold uint32
		var pacing uint64
		var mode string
		if _, err := fmt.Sscan(line, &milliseconds, &acked, &flight, &limited,
			&window, &threshold, &pacing, &mode); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		now := start.Add(time.Duration(milliseconds) * time.Millisecond)
		interval, measuredRTT := rtt, rtt
		if limited != 0 {
			interval *= 2
		}
		if acked == 0 {
			measuredRTT = 0
		}
		sample := &tcpDeliveryRateSample{
			priorDelivered: uint32(state.DeliveredBytes) & tcpDeliveryDeliveredMask,
			acked:          acked, delivered: acked, interval: interval,
			rtt: measuredRTT, smoothedRTT: rtt, ackTime: now,
			inFlight: flight, priorInFlight: flight + acked,
			applicationLimited: limited != 0, valid: acked != 0,
		}
		state.DeliveredBytes += uint64(acked)
		controller.HandleCongestionEvent(&CongestionEvent{
			Type: CongestionEventACK, Time: now, State: state, RateSample: sample,
		})

		actualMode := controller.mode.String()
		actualPacing := congestionRateValue(controller.effectivePacingRate())
		if state.CongestionWindow != window || state.SlowStartThreshold != threshold ||
			actualPacing != pacing || actualMode != mode {
			t.Errorf("%d %d %d %d %d %d %d %s", milliseconds, acked, flight, limited,
				state.CongestionWindow, state.SlowStartThreshold, actualPacing, actualMode)
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
}
