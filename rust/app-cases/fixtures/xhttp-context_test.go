package xhttp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"github.com/metacubex/mihomo/common/contextutils"
)

type contextRequest struct {
	ctx       context.Context
	connected chan struct{}
}

type contextTransport chan contextRequest

func (transport contextTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	connected := make(chan struct{})
	transport <- contextRequest{ctx, connected}
	select {
	case <-connected:
		local, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{Conn: local})
		<-ctx.Done()
	case <-ctx.Done():
	}
	return nil, ctx.Err()
}

func contextResult[T any](t *testing.T, results <-chan T) T {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the XHTTP context fixture")
		var zero T
		return zero
	}
}

func TestMahoroXHTTPContextDialScope(t *testing.T) {
	requests := make(contextTransport, 2)
	client, err := NewClient(&Config{Host: "localhost", Path: "/cancel", Mode: "stream-one"},
		func() http.RoundTripper { return requests }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	dial := func(ctx context.Context) <-chan dialResult {
		result := make(chan dialResult, 1)
		go func() {
			conn, err := client.DialStreamOne(ctx)
			result <- dialResult{conn, err}
		}()
		return result
	}
	firstCtx, firstCancel := context.WithCancel(context.Background())
	defer firstCancel()
	firstDial := dial(firstCtx)
	firstRequest := contextResult(t, requests)
	close(firstRequest.connected)
	first := contextResult(t, firstDial)
	if first.err != nil {
		t.Fatal(first.err)
	}
	defer first.conn.Close()
	firstCancel()
	select {
	case <-firstRequest.ctx.Done():
		t.Fatal("an established request was cancelled by its caller")
	case <-time.After(30 * time.Millisecond):
	}

	secondCtx, secondCancel := context.WithCancel(context.Background())
	defer secondCancel()
	secondDial := dial(secondCtx)
	secondRequest := contextResult(t, requests)
	select {
	case <-secondDial:
		t.Fatal("the pending request was released before its own GotConn callback")
	default:
	}
	secondCancel()
	second := contextResult(t, secondDial)
	if !errors.Is(second.err, context.Canceled) {
		t.Fatalf("expected the pending request to be cancelled, got %v", second.err)
	}
	if secondRequest.ctx.Err() != context.Canceled || firstRequest.ctx.Err() != nil {
		t.Fatalf("unexpected request contexts: first %v, second %v", firstRequest.ctx.Err(), secondRequest.ctx.Err())
	}
}

func TestMahoroXHTTPContextWithoutCancelKeepsValues(t *testing.T) {
	type key int
	parent := context.WithValue(context.Background(), key(0), "route")
	parent, cancel := context.WithTimeout(parent, time.Minute)
	detached := contextutils.WithoutCancel(parent)
	cancel()
	if _, ok := detached.Deadline(); ok || detached.Done() != nil || detached.Err() != nil || detached.Value(key(0)) != "route" {
		t.Fatalf("unexpected detached context: %v", detached)
	}
}
