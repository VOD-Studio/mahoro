package main

import (
	"errors"
	"fmt"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

var refused = errors.New("first write failed")

type stream struct {
	C.Conn
	trace *[]string
	early bool
	err   error
}

func (s *stream) Write(data []byte) (int, error) {
	*s.trace = append(*s.trace, fmt.Sprintf("write:%d", len(data)))
	s.early = false
	if s.err != nil {
		return 0, s.err
	}
	return len(data), nil
}

func (s *stream) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	_, err := s.Write(buffer.Bytes())
	return err
}

func (s *stream) NeedHandshake() bool { return s.early }
func (s *stream) Close() error {
	*s.trace = append(*s.trace, "transport-close")
	return refused
}

type packet struct {
	C.PacketConn
	trace *[]string
}

func (p *packet) Close() error {
	*p.trace = append(*p.trace, "transport-close")
	return refused
}

func writeScenario(buffered bool) {
	trace := []string{}
	upstream := &stream{trace: &trace, early: true}
	inner := callback.NewFirstWriteCallBackConn(upstream, func(err error) {
		trace = append(trace, fmt.Sprintf("inner:%t", errors.Is(err, refused)))
	})
	outer := callback.NewFirstWriteCallBackConn(inner, func(err error) {
		trace = append(trace, fmt.Sprintf("outer:%t", errors.Is(err, refused)))
	})
	trace = append(trace, fmt.Sprintf("handshake:%t", N.NeedHandshake(outer)))
	if buffered {
		upstream.err = refused
		buffer := buf.New()
		_, _ = buffer.WriteString("first")
		_ = outer.WriteBuffer(buffer)
	} else {
		_, _ = outer.Write([]byte("first"))
	}
	trace = append(trace, fmt.Sprintf("handshake:%t", N.NeedHandshake(outer)))
	upstream.err = nil
	_, _ = outer.Write([]byte("second"))
	fmt.Println(trace)
}

func checkClose(wrap func(*[]string, func()) interface{ Close() error }) {
	trace := []string{}
	conn := wrap(&trace, func() { trace = append(trace, "callback-close") })
	if !errors.Is(conn.Close(), refused) || !errors.Is(conn.Close(), refused) {
		panic("lost the underlying close error")
	}
	fmt.Println(trace)
}

func main() {
	writeScenario(false)
	writeScenario(true)
	checkClose(func(trace *[]string, close func()) interface{ Close() error } {
		return callback.NewCloseCallbackConn(&stream{trace: trace}, close)
	})
	checkClose(func(trace *[]string, close func()) interface{ Close() error } {
		return callback.NewCloseCallbackPacketConn(&packet{trace: trace}, close)
	})
}
