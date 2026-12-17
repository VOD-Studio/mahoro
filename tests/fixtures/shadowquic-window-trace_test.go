package quic

import (
	"fmt"
	"testing"
	"time"

	"github.com/metacubex/jls-quic-go/internal/monotime"
	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/utils"
)

type windowTrace struct {
	t       *testing.T
	rtt     *utils.RTTStats
	conn    *connectionFlowController
	streams [2]*streamFlowController
	ends    [2]protocol.ByteCount
}

func traceTime(ms int) monotime.Time {
	return monotime.Time(time.Second + time.Duration(ms)*time.Millisecond)
}

func traceLine(format string, args ...any) {
	fmt.Printf("window-trace "+format+"\n", args...)
}

func traceWindow(t *testing.T, streamInitial, streamMax, connInitial, connMax protocol.ByteCount) *windowTrace {
	traceLine("start %d %d %d %d", streamInitial, streamMax, connInitial, connMax)
	f := &windowTrace{t: t, rtt: &utils.RTTStats{}}
	f.conn = newConnectionFlowController(connInitial, connMax, func(protocol.ByteCount) bool { return true }, f.rtt, utils.DefaultLogger)
	for index := range f.streams {
		f.streams[index] = newStreamFlowController(protocol.StreamID(index*4), f.conn, streamInitial, streamMax, 0, f.rtt, utils.DefaultLogger)
	}
	return f
}

func (f *windowTrace) recv(at, index int, size protocol.ByteCount) {
	f.t.Helper()
	f.ends[index] += size
	if err := f.streams[index].UpdateHighestReceived(f.ends[index], false, traceTime(at)); err != nil {
		f.t.Fatal(err)
	}
	traceLine("recv %d %d %d", at, index, size)
}

func (f *windowTrace) read(index int, size protocol.ByteCount) {
	f.streams[index].AddBytesRead(size)
	traceLine("read %d %d", index, size)
}

func (f *windowTrace) check(at, rtt int) {
	if rtt != 0 {
		f.rtt.UpdateRTT(time.Duration(rtt)*time.Millisecond, 0)
	}
	now := traceTime(at)
	first := f.conn.GetWindowUpdate(now)
	stream0 := f.streams[0].GetWindowUpdate(now)
	stream1 := f.streams[1].GetWindowUpdate(now)
	followup := f.conn.GetWindowUpdate(now)
	traceLine("check %d %d %d %d %d %d", at, rtt, first, stream0, stream1, followup)
}

func TestMahoroReceiveWindowTrace(t *testing.T) {
	f := traceWindow(t, 1000, 8000, 1500, 12000)
	f.recv(0, 0, 1000)
	f.read(0, 249)
	f.check(1, 20)
	f.read(0, 1)
	f.check(1, 20)
	f.read(0, 250)
	f.check(2, 20)
	f.read(0, 251)
	f.check(3, 20)
	f.recv(4, 0, 1250)
	f.read(0, 1250)
	f.check(5, 20)
	f.recv(6, 0, 2500)
	f.read(0, 2500)
	f.check(7, 20)
	f.recv(8, 0, 4200)
	f.read(0, 4200)
	f.check(9, 20)

	f = traceWindow(t, 1000, 8000, 3000, 18000)
	f.recv(0, 0, 1000)
	f.recv(1, 1, 1000)
	f.read(0, 600)
	f.check(5, 0) // no RTT sample yet
	f.read(1, 600)
	f.check(49, 20) // exactly four RTTs per window consumed by stream 1
	f.recv(1000, 0, 600)
	f.recv(1000, 1, 600)
	f.read(0, 700)
	f.read(1, 300)
	f.check(1001, 20) // a slow epoch does not grow the window
	f.recv(1002, 0, 700)
	f.recv(1002, 1, 300)
	f.read(0, 600)
	f.read(1, 300)
	f.check(1003, 20) // both streams grow within their own epochs

	f = traceWindow(t, 1000, 1000, 1500, 1500)
	f.recv(0, 0, 801)
	f.read(0, 751)
	f.check(1, 20)
	f.recv(2, 0, 800)
	f.read(0, 800)
	f.check(3, 20) // explicit fixed window limits

	f = traceWindow(t, 1000, 2000, 1500, 24000)
	f.recv(0, 0, 800)
	f.recv(0, 1, 600)
	f.read(0, 400)
	f.read(1, 400)
	f.check(2, 20) // a busy connection grows independently of its streams
}
