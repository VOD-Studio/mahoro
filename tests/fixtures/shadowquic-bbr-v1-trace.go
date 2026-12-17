package main

import (
	"fmt"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"

	target "github.com/metacubex/mihomo/transport/tuic/congestion"
)

type fixedRTT struct {
	congestion.RTTStatsProvider
}

func (fixedRTT) MinRTT() time.Duration      { return 15 * time.Millisecond }
func (fixedRTT) SmoothedRTT() time.Duration { return 20 * time.Millisecond }

func main() {
	for _, cwnd := range []congestion.ByteCount{1, 8, 32} {
		trace(cwnd)
	}
}

func trace(cwnd congestion.ByteCount) {
	sender := target.NewBBRSender(1280, cwnd*1280, 10000*1280)
	sender.SetRTTStatsProvider(fixedRTT{})
	start := monotime.Time(time.Second)
	now := func(ms time.Duration) monotime.Time { return start.Add(ms * time.Millisecond) }
	report := func(at time.Duration, flight congestion.ByteCount) {
		wait := sender.TimeUntilSend(flight)
		ready := sender.HasPacingBudget(now(at))
		var nanos int64
		if !ready && !wait.IsZero() {
			nanos = wait.Sub(now(at)).Nanoseconds()
		}
		fmt.Printf("%d %d %d %t %t %t %d\n", cwnd, at, sender.GetCongestionWindow(),
			sender.InSlowStart(), sender.InRecovery(), ready, nanos)
	}
	send := func(at time.Duration, pn congestion.PacketNumber, flight congestion.ByteCount) {
		sender.OnPacketSent(now(at), flight, pn, 1280, true)
	}
	feedback := func(at time.Duration, flight congestion.ByteCount, numbers []congestion.PacketNumber, lost ...congestion.PacketNumber) {
		sender.CanSend(flight)
		acks := make([]congestion.AckedPacketInfo, 0, len(numbers))
		for _, pn := range numbers {
			acks = append(acks, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1280})
		}
		losses := make([]congestion.LostPacketInfo, 0, len(lost))
		for _, pn := range lost {
			losses = append(losses, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: 1280})
		}
		sender.OnCongestionEventEx(flight, now(at), acks, losses)
		report(at, flight)
	}
	report(0, 0)
	for pn := 1; pn <= 9; pn++ {
		send(0, congestion.PacketNumber(pn), congestion.ByteCount(pn*1280))
	}
	report(0, 11520)
	report(1, 11520)
	feedback(20, 11520, []congestion.PacketNumber{1, 2, 3}, 4)
	send(22, 10, 7680)
	send(23, 11, 8960)
	feedback(42, 8960, []congestion.PacketNumber{6, 10})
	feedback(43, 6400, []congestion.PacketNumber{11})
	feedback(44, 5120, []congestion.PacketNumber{5, 7})
	sender.SetMaxDatagramSize(1400)
	report(45, 2560)
	send(10090, 12, 3840)
	feedback(10110, 3840, []congestion.PacketNumber{12})
	send(10330, 13, 3840)
	feedback(10350, 3840, []congestion.PacketNumber{13})
	for pn := congestion.PacketNumber(14); pn <= 19; pn++ {
		at := 10400 + time.Duration(pn-14)*30
		send(at, pn, 1280)
		feedback(at+20, 1280, []congestion.PacketNumber{pn})
	}
}
