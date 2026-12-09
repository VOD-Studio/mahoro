package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"

	target "github.com/metacubex/mihomo/transport/tuic/congestion_v2"
)

type fixedRTT struct {
	congestion.RTTStatsProvider
}

func (fixedRTT) MinRTT() time.Duration { return 20 * time.Millisecond }

func main() {
	for _, profile := range []target.Profile{"conservative", "standard", "aggressive", "unrecognized"} {
		trace(profile, 32)
		trace(profile, 8)
	}
}

func trace(profile target.Profile, cwnd congestion.ByteCount) {
	const size = 1280
	const flight = 90000
	sender := target.NewBbrSender(size, cwnd, profile)
	sender.SetRTTStatsProvider(fixedRTT{})
	start := monotime.Time(time.Second)
	now := func(us int) monotime.Time { return start.Add(time.Duration(us) * time.Microsecond) }
	fmt.Printf("start %s %d\n", profile, cwnd)
	report := func(at int) {
		ready := sender.HasPacingBudget(now(at))
		wait := int64(0)
		if !ready {
			wait = sender.TimeUntilSend(0).Sub(now(at)).Nanoseconds()
		}
		fmt.Printf("check %d %d %d %t %t %t %d\n", at, sender.GetCongestionWindow(), sender.PacingRate(),
			sender.InSlowStart(), sender.InRecovery(), ready, wait)
	}
	send := func(at int, pn int, inFlight int) {
		sender.OnPacketSent(now(at), congestion.ByteCount(inFlight), congestion.PacketNumber(pn), size, true)
		fmt.Printf("send %d %d %d %d\n", at, pn, inFlight, size)
	}
	feedback := func(at int, prior congestion.ByteCount, acked, lost []int) {
		acks := make([]congestion.AckedPacketInfo, 0, len(acked))
		for _, pn := range acked {
			acks = append(acks, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(pn), BytesAcked: size})
		}
		losses := make([]congestion.LostPacketInfo, 0, len(lost))
		for _, pn := range lost {
			losses = append(losses, congestion.LostPacketInfo{PacketNumber: congestion.PacketNumber(pn), BytesLost: size})
		}
		sender.OnCongestionEventEx(prior, now(at), acks, losses)
		fmt.Printf("feedback %d %d %s %s\n", at, prior, packetList(acked), packetList(lost))
		report(at)
	}

	report(0)
	for pn := 1; sender.HasPacingBudget(now(0)); pn++ {
		send(0, pn, pn*size)
	}
	report(0)

	feedback(20000, flight, []int{1, 2, 3}, nil)
	for round := 0; round < 9; round++ {
		pn := 100 + round*3
		at := 30000 + round*50000
		send(at, pn, flight)
		send(at+2000, pn+1, flight)
		send(at+4000, pn+2, flight)
		if round == 4 || round == 7 {
			feedback(at+25000, flight, []int{pn, pn + 2}, []int{pn + 1})
		} else {
			feedback(at+25000, flight, []int{pn, pn + 1, pn + 2}, nil)
		}
	}

	sender.SetMaxDatagramSize(1400)
	fmt.Println("mtu 1400")
	report(500000)
	send(10490000, 150, flight)
	feedback(10510000, flight, []int{150}, nil)
	send(10520000, 151, flight)
	feedback(10540000, flight, nil, []int{151})
}

func packetList(packets []int) string {
	if len(packets) == 0 {
		return "-"
	}
	var numbers []string
	for _, pn := range packets {
		numbers = append(numbers, strconv.Itoa(pn))
	}
	return strings.Join(numbers, ",")
}
