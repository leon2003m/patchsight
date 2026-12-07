// Package runutil holds two small helpers of the background refreshers: a periodic loop and a
// bounded buffer for the tail of a command's output.
package runutil

import (
	"context"
	"time"
)

// Every calls fn now and then every interval until ctx ends.
func Every(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	fn(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn(ctx)
		}
	}
}

// Tail is an io.Writer that keeps the last Max bytes written to it.
type Tail struct {
	Max int
	b   []byte
}

func (t *Tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.Max {
		t.b = t.b[len(t.b)-t.Max:]
	}
	return len(p), nil
}

// String returns the kept bytes.
func (t *Tail) String() string { return string(t.b) }
