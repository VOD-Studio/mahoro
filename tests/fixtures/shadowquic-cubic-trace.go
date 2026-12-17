package main

import (
	"fmt"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"

	target "github.com/metacubex/mihomo/transport/tuic/congestion"
)

type traceRTT struct {
	congestion.RTTStatsProvider
	latest, minimum, smoothed time.Duration
}

func (r *traceRTT) LatestRTT() time.Duration   { return r.latest }
func (r *traceRTT) MinRTT() time.Duration      { return r.minimum }
func (r *traceRTT) SmoothedRTT() time.Duration { return r.smoothed }

func main() {
	for _, reno := range []bool{false, true} {
		trace(reno)
	}
}

func trace(reno bool) {
	const initialMTU = 1280
	base := monotime.Time(time.Second)
	now := func(micros int) monotime.Time { return base.Add(time.Duration(micros) * time.Microsecond) }
	model := target.NewCubicSender(initialMTU, reno)
	rtt := &traceRTT{latest: 20 * time.Millisecond, minimum: 20 * time.Millisecond, smoothed: 20 * time.Millisecond}
	model.SetRTTStatsProvider(rtt)
	fmt.Printf("start %t\n", reno)
	check := func(at int, flight congestion.ByteCount) {
		ready := model.HasPacingBudget(now(at))
		wait := model.TimeUntilSend(flight)
		var nanos int64
		if !ready && !wait.IsZero() {
			nanos = wait.Sub(now(at)).Nanoseconds()
		}
		fmt.Printf("check %d %d %d %t %t %t %t %d\n", at, flight, model.GetCongestionWindow(),
			model.InSlowStart(), model.InRecovery(), model.CanSend(flight), ready, nanos)
	}
	send := func(at int, pn congestion.PacketNumber, size congestion.ByteCount, tracked bool) {
		model.OnPacketSent(now(at), 0, pn, size, tracked)
		fmt.Printf("send %d %d %d %t\n", at, pn, size, tracked)
	}
	ack := func(at int, pn congestion.PacketNumber, size, flight congestion.ByteCount) {
		model.OnPacketAcked(pn, size, flight, now(at))
		fmt.Printf("ack %d %d %d %d\n", at, pn, size, flight)
	}
	loss := func(pn congestion.PacketNumber, size congestion.ByteCount) {
		model.OnCongestionEvent(pn, size, 0)
		fmt.Printf("congestion %d\n", pn)
	}
	sample := func(ms int) {
		rtt.latest = time.Duration(ms) * time.Millisecond
		rtt.minimum = min(rtt.minimum, rtt.latest)
		rtt.smoothed = (7*rtt.smoothed + rtt.latest) / 8
		model.MaybeExitSlowStart()
		fmt.Printf("rtt %d\n", ms)
	}

	check(0, 40959)
	check(0, 40960)
	for pn := congestion.PacketNumber(1); pn <= 9; pn++ {
		send(0, pn, initialMTU, true)
	}
	send(0, 10, 1200, false)
	check(0, 11520)
	check(450, 11520)
	check(1000, 11520)
	ack(20000, 1, 1276, 10*initialMTU)
	check(20000, 10*initialMTU)

	// A delay increase measured throughout one receive round exits hybrid slow start.
	for pn := congestion.PacketNumber(11); pn <= 46; pn++ {
		send(21000, pn, initialMTU, true)
	}
	for pn := congestion.PacketNumber(11); pn <= 18; pn++ {
		at := 59000 + int(pn)*1000
		sample(36)
		ack(at, pn, 1140, 53000)
		check(at, 53000)
	}
	loss(19, 1280)
	loss(22, 1280)
	ack(80000, 21, 1280, 35000)
	check(80000, 35000)
	for pn := congestion.PacketNumber(47); pn <= 80; pn++ {
		at := 85000 + int(pn-47)*1000
		send(at, pn, 1200, true)
	}
	for pn := congestion.PacketNumber(47); pn <= 80; pn++ {
		at := 85000 + int(pn-47)*1000
		ack(at+36000, pn, 1200, 60000)
		check(at+36000, 29000)
	}
	// A new congestion episode and a later increase in the path's MTU.
	loss(80, 0)
	check(155000, 20000)
	sample(1000)
	for pn := congestion.PacketNumber(81); pn <= 90; pn++ {
		send(165000, pn, 1280, true)
	}
	check(165000, 12800)
	check(166000, 12800)
	model.SetMaxDatagramSize(1400)
	fmt.Println("mtu 1400")
	ack(175000, 90, 1200, 750)
	check(175000, 750)
	send(190000, 91, 1400, true)
	ack(220000, 91, 1400, 65000)
	check(220000, 65000)
}
