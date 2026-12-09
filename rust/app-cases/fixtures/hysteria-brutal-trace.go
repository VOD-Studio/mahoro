package main

import (
	"fmt"
	"time"

	hysteria "github.com/metacubex/mihomo/transport/hysteria/congestion"
	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"
)

type traceRTT struct {
	congestion.RTTStatsProvider
	latest, smoothed time.Duration
}

func (r *traceRTT) LatestRTT() time.Duration   { return r.latest }
func (r *traceRTT) SmoothedRTT() time.Duration { return r.smoothed }

type sample struct {
	at, rttMicros int
	ack, loss     int
	mtu           congestion.ByteCount
}

func trace(rate congestion.ByteCount, rows []sample) {
	sender := hysteria.NewBrutalSender(rate)
	rtt := &traceRTT{}
	sender.SetRTTStatsProvider(rtt)
	for _, row := range rows {
		now := monotime.Time(10*time.Second + time.Duration(row.at)*time.Microsecond)
		sender.SetMaxDatagramSize(row.mtu)
		if row.rttMicros != 0 {
			rtt.latest = time.Duration(row.rttMicros) * time.Microsecond
			if rtt.smoothed == 0 {
				rtt.smoothed = rtt.latest
			} else {
				rtt.smoothed = (7*rtt.smoothed + rtt.latest) / 8
			}
		}
		if row.ack != 0 || row.loss != 0 {
			sender.OnCongestionEventEx(0, now,
				make([]congestion.AckedPacketInfo, row.ack),
				make([]congestion.LostPacketInfo, row.loss))
		}
		burst := 0
		for sender.HasPacingBudget(now) {
			sender.OnPacketSent(now, 0, 0, row.mtu, true)
			burst++
		}
		window := sender.GetCongestionWindow()
		fmt.Printf("%d %d %d %t %t\n", window, burst,
			sender.TimeUntilSend(0).Sub(now).Nanoseconds(), sender.CanSend(window-1), sender.CanSend(window))
	}
}

func main() {
	trace(1_000_000, []sample{
		{0, 0, 0, 0, 1252},
		{1000, 0, 0, 0, 1252},
		{1252, 0, 0, 0, 1252},
		{1_000_000, 20_000, 49, 0, 1252},
		{1_000_000, 0, 0, 1, 1252},
		{2_000_000, 40_000, 0, 40, 1252},
		{3_000_000, 10_000, 200, 0, 1252},
		{8_000_000, 0, 1, 0, 1400},
		{14_000_000, 0, 40, 10, 1400},
	})
	trace(1_000_000, []sample{{0, 400, 1, 0, 1252}})
	trace(10_000_000, []sample{{0, 0, 0, 0, 1252}, {1000, 0, 0, 0, 1252}})
}
