package chatbot

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sleeper records the waits that the bot asks for and returns at once.
type sleeper struct {
	mu sync.Mutex
	d  []time.Duration
}

func (s *sleeper) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.d = append(s.d, d)
	s.mu.Unlock()
	return ctx.Err()
}

func (s *sleeper) got() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.d...)
}

func limited429(w http.ResponseWriter, body, header string) {
	if header != "" {
		w.Header().Set("Retry-After", header)
	}
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(body))
}

func TestSendHonoursRetryAfterAndStillReplies(t *testing.T) {
	h := newHarness(t)
	sl := &sleeper{}
	h.opts.Sleep = sl.sleep
	var puts atomic.Int32
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			switch puts.Add(1) {
			case 1:
				limited429(w, `{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":2500}`, "")
				return
			case 2:
				limited429(w, `{"errcode":"M_LIMIT_EXCEEDED"}`, "1")
				return
			case 3:
				limited429(w, `{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":3600000}`, "")
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
	got := askText(t, h, "CVE-2026-1000?", 1)
	if len(got) != 1 || got[0].ReplyTo != "$q" {
		t.Fatalf("answers: %+v", got)
	}
	want := []time.Duration{2500 * time.Millisecond, time.Second, maxRetryWait}
	if g := sl.got(); len(g) != len(want) || g[0] != want[0] || g[1] != want[1] || g[2] != want[2] {
		t.Errorf("waits %v, want %v", g, want)
	}
}

func TestSyncHonoursRetryAfter(t *testing.T) {
	h := newHarness(t)
	sl := &sleeper{}
	h.opts.Sleep = sl.sleep
	var syncs atomic.Int32
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sync") && r.URL.Query().Get("since") != "" && syncs.Add(1) == 1 {
			limited429(w, `{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":700}`, "")
			return
		}
		inner.ServeHTTP(w, r)
	})
	got := askText(t, h, "CVE-2026-1000?", 1)
	if len(got) != 1 {
		t.Fatalf("answers: %+v", got)
	}
	if g := sl.got(); len(g) == 0 || g[0] != 700*time.Millisecond {
		t.Errorf("waits %v", g)
	}
}

func TestRateLimitNoticeOncePerSenderAndWindow(t *testing.T) {
	h := newHarness(t)
	var offset atomic.Int64 // seconds
	h.opts.Now = func() time.Time { return t0.Add(time.Duration(offset.Load()) * time.Second) }
	h.opts.RoomGap = 30 * time.Second
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {
		msg("$a", owner, "CVE-2026-1000", after(time.Second)),
		msg("$b", owner, "CVE-2026-1000", after(time.Second)),
		msg("$c", owner, "CVE-2026-1000", after(time.Second)),
	}})
	stop := h.run(t)
	h.settle(t)
	msgs := h.hs.messages()
	if len(msgs) != 2 || msgs[0].ReplyTo != "$a" || msgs[1].ReplyTo != "$b" ||
		!strings.Contains(msgs[1].Body, "Rate limited") || !strings.Contains(msgs[1].Body, "30 s") {
		t.Fatalf("first window: %+v", msgs)
	}
	// a second drop inside the window gets no second notice
	offset.Store(10)
	h.hs.queue("s3", map[string][]map[string]any{roomG: {msg("$d", owner, "CVE-2026-1000", after(time.Second))}})
	h.settle(t)
	if n := len(h.hs.messages()); n != 2 {
		t.Fatalf("second drop inside the window got a notice: %d messages", n)
	}
	// after the window the room gap is over too: a question is answered
	offset.Store(100)
	h.hs.queue("s4", map[string][]map[string]any{roomG: {msg("$e", owner, "CVE-2026-1000", after(time.Second))}})
	waitFor(t, "answer after the window", func() bool { return len(h.hs.messages()) >= 3 })
	stop()
	if m := h.hs.messages()[2]; m.ReplyTo != "$e" || strings.Contains(m.Body, "Rate limited") {
		t.Errorf("third message: %+v", m)
	}
}

func gapEvents(ids ...string) []map[string]any {
	var out []map[string]any
	for _, id := range ids {
		out = append(out, msg(id, owner, "CVE-2026-1000", after(time.Duration(id[2]-'0')*time.Second)))
	}
	return out
}

func queueLimited(h *homeserver, next, prev string, events []map[string]any) {
	join := map[string]any{roomG: map[string]any{"timeline": map[string]any{
		"events": events, "limited": true, "prev_batch": prev}}}
	b, _ := json.Marshal(map[string]any{"next_batch": next, "rooms": map[string]any{"join": join}})
	h.mu.Lock()
	h.syncs = append(h.syncs, b)
	h.mu.Unlock()
}

func TestLimitedSyncReadsTheGap(t *testing.T) {
	h := newHarness(t)
	h.opts.Now = ticking()
	var mu sync.Mutex
	var queries []string
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			mu.Lock()
			queries = append(queries, r.URL.RawQuery)
			mu.Unlock()
			// newest first; $e1 was handled before, so paging stops there
			b, _ := json.Marshal(map[string]any{"chunk": gapEvents("$e4", "$e3", "$e2", "$e1"), "end": "pb2"})
			_, _ = w.Write(b)
			return
		}
		inner.ServeHTTP(w, r)
	})
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: gapEvents("$e1")})
	queueLimited(h.hs, "s3", "pb1", gapEvents("$e5"))
	stop := h.run(t)
	waitFor(t, "five replies", func() bool { return len(h.hs.messages()) >= 5 })
	stop()
	var order []string
	for _, m := range h.hs.messages() {
		order = append(order, m.ReplyTo)
	}
	if strings.Join(order, ",") != "$e1,$e2,$e3,$e4,$e5" {
		t.Errorf("replies in order: %v", order)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != 1 || !strings.Contains(queries[0], "dir=b") || !strings.Contains(queries[0], "from=pb1") {
		t.Errorf("messages calls: %v", queries)
	}
}

func TestLimitedSyncPagingIsBounded(t *testing.T) {
	h := newHarness(t)
	h.opts.Now = ticking()
	var calls atomic.Int32
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			n := calls.Add(1)
			// endless history, all newer than the floor
			ev := msg("$g"+string(rune('a'+n)), owner, "no cve here", after(time.Hour))
			b, _ := json.Marshal(map[string]any{"chunk": []map[string]any{ev}, "end": "more"})
			_, _ = w.Write(b)
			return
		}
		inner.ServeHTTP(w, r)
	})
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$e1", owner, "hello", after(time.Second))}})
	queueLimited(h.hs, "s3", "pb1", []map[string]any{})
	stop := h.run(t)
	h.settle(t)
	stop()
	if n := calls.Load(); n != maxGapPages {
		t.Errorf("/messages calls: %d, want %d", n, maxGapPages)
	}
}

// A homeserver clock that is far behind or ahead must not drop fresh
// questions. Only the backlog of the first sync is skipped, by position.
func TestStartupUsesSyncPositionNotTheClock(t *testing.T) {
	h := newHarness(t)
	h.opts.Now = ticking()
	h.hs.queue("s1", map[string][]map[string]any{roomG: {msg("$backlog", owner, "CVE-2026-1000", after(time.Second))}})
	h.hs.queue("s2", map[string][]map[string]any{roomG: {
		msg("$slow", owner, "CVE-2026-1000", after(-3*time.Hour)), // homeserver clock behind
	}})
	h.hs.queue("s3", map[string][]map[string]any{roomG: {
		msg("$fast", owner, "CVE-2026-1000", after(5*time.Hour)), // homeserver clock ahead
	}})
	stop := h.run(t)
	waitFor(t, "two replies", func() bool { return len(h.hs.messages()) >= 2 })
	h.settle(t)
	stop()
	var order []string
	for _, m := range h.hs.messages() {
		order = append(order, m.ReplyTo)
	}
	if strings.Join(order, ",") != "$slow,$fast" {
		t.Errorf("replies: %v", order)
	}
}
