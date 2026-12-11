// Overlay into the pinned Go transport/sudoku/obfs/httpmask package.
package httpmask

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type preconnectWitness struct {
	net.Conn
	unblock chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *preconnectWitness) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func startWitnesses(t *testing.T, p *preparedConnPool, count int) <-chan *preconnectWitness {
	t.Helper()
	started := make(chan *preconnectWitness, count)
	p.fill(context.Background(), count, func(ctx context.Context) (net.Conn, error) {
		left, right := net.Pipe()
		witness := &preconnectWitness{Conn: left, unblock: make(chan struct{}), closed: make(chan struct{})}
		t.Cleanup(func() {
			_ = left.Close()
			_ = right.Close()
		})
		started <- witness
		<-witness.unblock
		return witness, nil
	}, nil)
	return started
}

func awaitPool(t *testing.T, p *preparedConnPool, ready, pending int) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for {
		p.mu.Lock()
		active, count, changed := len(p.ready), p.pending, p.changed
		p.mu.Unlock()
		if (active == ready || ready < 0) && count == pending {
			return
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatalf("ready=%d pending=%d, wanted ready=%d pending=%d", active, count, ready, pending)
		}
	}
}

func assertWitnessClosed(t *testing.T, conn *preconnectWitness) {
	t.Helper()
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("socket stayed open")
	}
}

func TestMahoroPinnedPreconnectFifoPermitsAndClose(t *testing.T) {
	if sessionPreconnectCount() != 3 || maxPreconnectedConns != 64 || preconnectedConnTTL != 4*time.Second {
		t.Fatal("pinned preconnect bounds changed")
	}
	limiter := newPreconnectLimiter(2)
	p := newPreparedConnPool(limiter)
	t.Cleanup(p.close)
	started := startWitnesses(t, p, 3)
	first, second := <-started, <-started
	awaitPool(t, p, 0, 2)
	select {
	case <-started:
		t.Fatal("speculative dial exceeded the global capacity")
	default:
	}
	close(second.unblock)
	awaitPool(t, p, 1, 1)
	close(first.unblock)
	awaitPool(t, p, 2, 0)
	if release, ok := limiter.acquire(); ok {
		release()
		t.Fatal("prepared sockets did not retain their permits")
	}
	conn, ok, err := p.take(context.Background())
	if !ok || err != nil || conn != second {
		t.Fatalf("FIFO did not return the first completed dial: %v, %t, %v", conn, ok, err)
	}
	release, ok := limiter.acquire()
	if !ok {
		t.Fatal("delivered socket retained its permit")
	}
	release()
	p.close()
	assertWitnessClosed(t, first)
	select {
	case <-second.closed:
		t.Fatal("closing the pool closed a delivered socket")
	default:
	}
}

func TestMahoroPinnedPreconnectClearAndCancellation(t *testing.T) {
	p := newPreparedConnPool(newPreconnectLimiter(3))
	t.Cleanup(p.close)
	started := startWitnesses(t, p, 2)
	first, second := <-started, <-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, ok, err := p.take(ctx); conn != nil || ok || err != context.Canceled {
		t.Fatalf("cancelled take changed the pool: %v, %t, %v", conn, ok, err)
	}
	close(first.unblock)
	awaitPool(t, p, 1, 1)
	p.clearIdle()
	assertWitnessClosed(t, first)
	awaitPool(t, p, 0, 1)
	close(second.unblock)
	awaitPool(t, p, 1, 0)
	if conn, ok, err := p.take(context.Background()); conn != second || !ok || err != nil {
		t.Fatalf("idle clear discarded an in-progress dial: %v, %t, %v", conn, ok, err)
	}
	third := <-startWitnesses(t, p, 1)
	p.close()
	if conn, ok, err := p.take(context.Background()); conn != nil || ok || err != nil {
		t.Fatalf("closed pool did not release waiters: %v, %t, %v", conn, ok, err)
	}
	close(third.unblock)
	assertWitnessClosed(t, third)
	awaitPool(t, p, 0, 0)
}

func TestMahoroPinnedPreconnectUsesAbsoluteDeadline(t *testing.T) {
	var (
		observed = make(chan context.Context, 1)
		finished = make(chan struct{})
	)
	d := newPreconnectDialer("cover.test:80", "127.0.0.1:1234", "", nil, func(ctx context.Context, _, _ string) (net.Conn, error) {
		observed <- ctx
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	})
	t.Cleanup(d.close)
	caller, cancel := context.WithDeadline(context.Background(), time.Now().Add(2*time.Second))
	deadline, _ := caller.Deadline()
	cancelDial := d.preconnect(caller, false, 1)
	t.Cleanup(cancelDial)
	var dialCtx context.Context
	select {
	case dialCtx = <-observed:
	case <-time.After(time.Second):
		t.Fatal("speculative dial did not start")
	}
	cancel()
	if got, ok := dialCtx.Deadline(); !ok || !got.Equal(deadline) || dialCtx.Err() != nil {
		t.Fatalf("deadline or cancellation did not match: %v, %t, %v", got, ok, dialCtx.Err())
	}
	cancelDial()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("ending authorization did not cancel the pending dial")
	}
	awaitPool(t, d.pool, 0, 0)
}
