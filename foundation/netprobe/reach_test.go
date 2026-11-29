package netprobe

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// A port that listens is reachable; one that refuses is unreachable; a try
// that hears nothing before its deadline is filtered.
func TestTryTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if r, _, err := TryTCP(t.Context(), open); r != Reachable || err != nil {
		t.Errorf("a listening port = %q, %v", r, err)
	}
	l.Close()
	if r, _, err := TryTCP(t.Context(), open); r != Unreachable || err != nil {
		t.Errorf("a closed port = %q, %v", r, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, err := range []error{os.ErrDeadlineExceeded, context.DeadlineExceeded, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}} {
		if r, got := classify(t.Context(), err); r != Filtered || got != nil {
			t.Errorf("classify(%v) = %q, %v", err, r, got)
		}
	}
	if r, _ := classify(ctx, errors.New("anything, once the try's time is up")); r != Filtered {
		t.Errorf("an error after the deadline = %q", r)
	}
	if r, _ := classify(t.Context(), &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}); r != Unreachable {
		t.Errorf("no route to host = %q", r)
	}
	if _, err := classify(t.Context(), errors.New("no such host")); err == nil {
		t.Error("an error that is no answer at all was taken for one")
	}
}
