package main

import (
	"fmt"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"

	target "github.com/metacubex/mihomo/transport/tuic/congestion_v2"
)

type fixedRTT struct {
	congestion.RTTStatsProvider
	smoothed time.Duration
}

func (r *fixedRTT) SmoothedRTT() time.Duration { return r.smoothed }

func main() {
	trace(1_000_000, []sample{
		{0, 0, 0, 0, 1280},
		{time.Millisecond, 0, 0, 0, 1280},
		{1280 * time.Microsecond, 0, 0, 0, 1280},
		{time.Second, 20 * time.Millisecond, 49, 0, 1280},
		{time.Second, 20 * time.Millisecond, 0, 1, 1280},
		{2 * time.Second, 20 * time.Millisecond, 0, 40, 1280},
		{3 * time.Second, 20 * time.Millisecond, 200, 0, 1280},
		{8 * time.Second, 400 * time.Microsecond, 1, 0, 1400},
		{14 * time.Second, 10 * time.Millisecond, 40, 10, 1400},
	})
	trace(10_000_000, []sample{
		{0, 0, 0, 0, 1280},
		{time.Millisecond, 0, 0, 0, 1280},
	})
}

type sample struct {
	at   time.Duration
	rtt  time.Duration
	ack  int
	loss int
	mtu  congestion.ByteCount
}

func trace(rate uint64, rows []sample) {
	sender := target.NewBrutalSender(rate)
	rtt := &fixedRTT{}
	sender.SetRTTStatsProvider(rtt)
	var mtu congestion.ByteCount = 1280
	for _, row := range rows {
		now := monotime.Time(10*time.Second + row.at)
		rtt.smoothed = row.rtt
		if row.mtu != mtu {
			mtu = row.mtu
			sender.SetMaxDatagramSize(mtu)
		}
		if row.ack != 0 || row.loss != 0 {
			sender.OnCongestionEventEx(0, now,
				make([]congestion.AckedPacketInfo, row.ack),
				make([]congestion.LostPacketInfo, row.loss))
		}
		burst := 0
		for sender.HasPacingBudget(now) {
			sender.OnPacketSent(now, 0, 0, mtu, true)
			burst++
		}
		window := sender.GetCongestionWindow()
		fmt.Printf("%d %d %d %t %t\n", window, burst,
			sender.TimeUntilSend(0).Sub(now).Nanoseconds(), sender.CanSend(window), sender.CanSend(window+1))
	}
}
