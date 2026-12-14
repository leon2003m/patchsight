// Package logonce keeps a condition that lasts for many sync cycles from filling the log.
// The first time a condition shows up it logs a warning; while it stays, later cycles log at debug level.
// A cycle that does not report the condition again forgets it (and logs one info line), so a later
// return warns again. Forgetting also bounds the memory: a host that is gone leaves no entry behind.
package logonce

import (
	"context"
	"log/slog"
	"sync"
)

// Tracker is safe for concurrent use. The zero value is ready to use.
type Tracker struct {
	mu   sync.Mutex
	seen map[string]*entry
}

type entry struct {
	msg  string
	args []any
	hit  bool // reported in the current cycle
}

// Warn logs msg at warn level when key is new, at debug level when it is known already.
// Either way the key counts as present in the current cycle.
func (t *Tracker) Warn(log *slog.Logger, key, msg string, args ...any) {
	t.mu.Lock()
	e, known := t.seen[key]
	if !known {
		if t.seen == nil {
			t.seen = map[string]*entry{}
		}
		e = &entry{msg: msg, args: args}
		t.seen[key] = e
	}
	e.hit = true
	t.mu.Unlock()
	if known {
		log.Debug(msg, args...)
		return
	}
	log.Warn(msg, args...)
}

// EndCycle forgets every key that was not reported since the last call and logs one info line
// "<message>: recovered" for it. Call it once after a complete cycle, never after a failed one:
// a cycle that could not look at the hosts proves nothing.
func (t *Tracker) EndCycle(log *slog.Logger) {
	type gone struct {
		msg  string
		args []any
	}
	var recovered []gone
	t.mu.Lock()
	for k, e := range t.seen {
		if e.hit {
			e.hit = false
			continue
		}
		recovered = append(recovered, gone{e.msg, e.args})
		delete(t.seen, k)
	}
	t.mu.Unlock()
	for _, g := range recovered {
		log.Log(context.Background(), slog.LevelInfo, g.msg+": recovered", g.args...)
	}
}
