package congestion

import (
	"fmt"
	"testing"
	"time"

	"github.com/metacubex/jls-quic-go/internal/monotime"
	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/utils"
)

func TestMahoroDefaultCongestionTrace(t *testing.T) {
	const mtu = protocol.InitialPacketSize
	const maxAckDelay = 25 * time.Millisecond
	base := monotime.Time(time.Second)
	at := func(nanos int64) monotime.Time { return base.Add(time.Duration(nanos)) }
	output := func(format string, args ...any) {
		fmt.Printf("congestion-trace "+format+"\n", args...)
	}
	rtt := utils.NewRTTStats()
	rtt.SetMaxAckDelay(maxAckDelay)
	sender := NewCubicSender(DefaultClock{}, rtt, &utils.ConnectionStats{}, mtu, true, nil)
	checkRTT := func() {
		output("check-rtt %d %d %d %d %d", rtt.LatestRTT(), rtt.MinRTT(), rtt.SmoothedRTT(), rtt.PTO(false), rtt.PTO(true))
	}
	check := func(nanos int64, flight protocol.ByteCount) {
		ready := sender.HasPacingBudget(at(nanos))
		wait := sender.TimeUntilSend(flight)
		var remaining time.Duration
		if !ready && !wait.IsZero() {
			remaining = wait.Sub(at(nanos))
		}
		output("check %d %d %d %t %t %t %t %d", nanos, flight, sender.GetCongestionWindow(),
			sender.InSlowStart(), sender.InRecovery(), sender.CanSend(flight), ready, remaining)
	}
	send := func(nanos int64, pn protocol.PacketNumber, size protocol.ByteCount, ackEliciting bool) {
		sender.OnPacketSent(at(nanos), 0, pn, size, ackEliciting)
		output("send %d %d %d %t", nanos, pn, size, ackEliciting)
	}
	ack := func(nanos int64, pn protocol.PacketNumber, size, flight protocol.ByteCount) {
		sender.OnPacketAcked(pn, size, flight, at(nanos))
		output("ack %d %d %d %d", nanos, pn, size, flight)
	}

	var largestAckedSent monotime.Time
	sample := func(sent, received int64, ackDelay time.Duration) {
		if largestAckedSent.IsZero() || !at(sent).Before(largestAckedSent) {
			rtt.UpdateRTT(at(received).Sub(at(sent)), ackDelay)
			largestAckedSent = at(sent)
		}
		sender.MaybeExitSlowStart()
		output("sample %d %d %d", sent, received, ackDelay)
		checkRTT()
	}
	loss := func(pn protocol.PacketNumber) {
		sender.OnCongestionEvent(pn, mtu, 0)
		output("congestion %d", pn)
	}

	output("start default")
	checkRTT()
	check(0, 32*mtu-1)
	check(0, 32*mtu)
	for pn := protocol.PacketNumber(0); pn < 10; pn++ {
		send(0, pn, mtu, true)
	}
	check(0, 10*mtu)
	check(1_000_000, 10*mtu)
	check(2_499_999, 10*mtu)
	check(2_500_000, 10*mtu)

	// Retry uses an RTT of at least 5ms and doesn't run hybrid slow start.
	rtt.UpdateRTT(5*time.Millisecond, 0)
	output("retry 2000000")
	checkRTT()
	check(2_000_000, 0)
	send(2_000_000, 10, mtu, true)
	sample(2_000_000, 13_750_250, 0)
	ack(13_750_250, 10, mtu, mtu)
	check(13_750_250, 0)

	// A high ack delay must not bring the sample below the minimum RTT.
	send(14_000_000, 11, mtu, true)
	sample(14_000_000, 42_425_377, 25*time.Millisecond)
	sample(2_000_000, 42_425_377, 0) // a late ACK from another packet number space
	ack(42_425_377, 11, mtu, 25000)
	check(42_425_377, 25000)

	for pn := protocol.PacketNumber(12); pn <= 50; pn++ {
		send(43_000_000+int64(pn-12)*1000, pn, mtu, true)
	}
	loss(12)
	ack(70_000_000, 13, mtu, 30000)
	check(70_000_000, 30000)
	loss(14)
	check(70_000_000, 30000)
	sender.SetMaxDatagramSize(1400)
	output("mtu 1400")
	send(75_000_000, 51, 1400, true)
	sample(75_000_000, 91_600_777, 2*time.Millisecond)
	ack(91_600_777, 51, 1400, 30000)
	check(91_600_777, 30000)
}
