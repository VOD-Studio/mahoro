package session

import (
	"context"
	"math"
	"net"
	"testing"
	"time"
)

// Run as an overlay in the pinned Go package to drive its ordered idle table
// and cleanup pass with controlled return times.
func TestMahoroAnyTLSPoolOrdering(t *testing.T) {
	client := NewClient(context.Background(), nil, nil, "", 0, 5*time.Second, 1, true)
	defer client.Close()
	if client.idleSessionTimeout != 30*time.Second {
		t.Fatalf("default timeout = %v", client.idleSessionTimeout)
	}
	add := func(sequence uint64, since time.Time) *Session {
		local, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		session := NewClientSession(local, nil, "")
		session.seq, session.idleSince = sequence, since
		client.sessions[sequence] = session
		client.idleSession.Insert(math.MaxUint64-sequence, session)
		return session
	}

	now := time.Now()
	first := add(1, now)
	second := add(2, now.Add(-time.Second))
	if got := client.getIdleSession(); got != second {
		t.Fatal("newest creation sequence must win over newest return time")
	}
	if got := client.getIdleSession(); got != first {
		t.Fatal("earlier idle carrier was lost")
	}
	client.idleSession.Insert(math.MaxUint64-1, first)
	client.idleSession.Insert(math.MaxUint64-2, second)
	third := add(3, now.Add(-time.Second))
	client.idleCleanupExpTime(now.Add(-time.Second))
	if client.idleSession.Len() != 3 {
		t.Fatal("cleanup must retain carriers precisely at the expiry boundary")
	}
	client.idleCleanupExpTime(now.Add(time.Second))
	if !first.IsClosed() || !second.IsClosed() || third.IsClosed() || !third.idleSince.After(now) {
		t.Fatal("cleanup must keep the newest expired carrier and refresh its idle timestamp")
	}
}
