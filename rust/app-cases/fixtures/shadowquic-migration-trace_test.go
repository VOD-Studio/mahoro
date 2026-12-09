package ackhandler

import (
	"fmt"
	"testing"
	"time"

	"github.com/metacubex/jls-quic-go/internal/monotime"
	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/utils"
	"github.com/metacubex/jls-quic-go/internal/wire"
)

type migrationStreamFrames struct{ pending int }

func (f *migrationStreamFrames) OnAcked(wire.Frame) {}
func (f *migrationStreamFrames) OnLost(wire.Frame)  { f.pending++ }

func TestMahoroMigrationTrace(t *testing.T) {
	const mtu = protocol.InitialPacketSize
	start := monotime.Time(time.Second)
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(20*time.Millisecond, 0)
	h := NewSentPacketHandler(0, mtu, rtt, &utils.ConnectionStats{}, true, false,
		nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	sender := h.getCongestionControl()
	for pn := protocol.PacketNumber(0); pn < 8; pn++ {
		sender.OnPacketSent(start, mtu, pn, mtu, true)
		sender.OnPacketAcked(pn, mtu, 100000, start.Add(20*time.Millisecond))
	}
	// Capture only frames that must be resent. DATAGRAM payloads aren't retransmittable.
	reliable := &migrationStreamFrames{}
	for pn := protocol.PacketNumber(8); pn < 10; pn++ {
		frames := []StreamFrame{{Frame: &wire.StreamFrame{Data: []byte{byte(pn)}}, Handler: reliable}}
		h.SentPacket(start, pn, protocol.InvalidPacketNumber, frames, nil, protocol.Encryption1RTT,
			protocol.ECNNon, mtu, false, false)
	}
	check := func(label string) {
		fmt.Printf("migration-trace %s %d %d %d %d\n", label, h.getCongestionControl().GetCongestionWindow(),
			h.getBytesInFlight(), rtt.SmoothedRTT().Nanoseconds(), reliable.pending)
	}
	check("before")
	h.MigratedPath(start.Add(30*time.Millisecond), mtu)
	if h.getCongestionControl() != sender {
		t.Fatal("migration replaced the sender")
	}
	check("after")
}
