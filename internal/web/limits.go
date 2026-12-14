package web

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Request limits (docs/SCALE.md, section 30). One slow page must never stop the other pages:
//   - every request has a deadline; its context reaches the database queries, so the queries stop
//     when the deadline passes or when the browser goes away;
//   - the pages that read much data share a few slots (heavy slots), so they can never hold all
//     read connections; the front page and the small pages always find a free connection;
//   - a request that waits too long for a slot gets a clean 503 page, not a hanging connection;
//   - a request slower than slowRequestAfter is logged with its path, time, slot wait and DB wait.
const (
	// defaultRequestTimeout is below the WriteTimeout of HTTPServer (30 s): the answer is an error
	// page, never a closed connection (a reverse proxy shows a closed connection as 502).
	defaultRequestTimeout = 25 * time.Second
	// defaultHeavySlots is the number of heavy requests that run together. The read pool has 8 connections.
	defaultHeavySlots = 3
	// heavyQueueWait is how long a heavy request waits for a slot before it gets the busy page.
	heavyQueueWait = 8 * time.Second
	// slowRequestAfter is the time above which a request is logged.
	slowRequestAfter = 2 * time.Second
)

// reqLimits is the state of the limits of one Server.
type reqLimits struct {
	timeout  time.Duration
	slots    chan struct{}
	queue    time.Duration
	slowAt   time.Duration
	poolWait func() time.Duration // total wait for a DB connection so far (optional)
	busy     atomic.Int64         // heavy requests that run now (for the log)
}

func newReqLimits(poolWait func() time.Duration) *reqLimits {
	n := defaultHeavySlots
	if v, err := strconv.Atoi(os.Getenv("PW_HEAVY_SLOTS")); err == nil && v > 0 {
		n = v
	}
	t := defaultRequestTimeout
	if v, err := time.ParseDuration(os.Getenv("PW_REQUEST_TIMEOUT")); err == nil && v > 0 {
		t = v
	}
	return &reqLimits{timeout: t, slots: make(chan struct{}, n), queue: heavyQueueWait, slowAt: slowRequestAfter, poolWait: poolWait}
}

// lightPath reports the requests that never take a heavy slot: the front page, the static
// files and the display settings. They read little or nothing.
func lightPath(p string) bool {
	switch p {
	case "/", "/theme", "/palette", "/skin":
		return true
	}
	return strings.HasPrefix(p, "/static/")
}

// limited wraps a route handler (after the authentication of guard) with the limits.
func (s *Server) limited(h Handler) Handler {
	l := s.limits
	return func(w http.ResponseWriter, r *http.Request, sess Session) {
		start := time.Now()
		var wait0 time.Duration
		if l.poolWait != nil {
			wait0 = l.poolWait()
		}
		ctx, cancel := context.WithTimeout(r.Context(), l.timeout)
		defer cancel()
		r = r.WithContext(ctx)
		var slotWait time.Duration
		heavy := !lightPath(r.URL.Path)
		var status int
		sw := &limitWriter{ResponseWriter: w, ctx: ctx}
		defer func() {
			total := time.Since(start)
			if total < l.slowAt {
				return
			}
			status = sw.status
			attrs := []any{"path", r.URL.Path, "method", r.Method, "status", status, "total", total.Round(time.Millisecond),
				"slot_wait", slotWait.Round(time.Millisecond), "heavy_running", l.busy.Load()}
			if l.poolWait != nil {
				attrs = append(attrs, "db_conn_wait", (l.poolWait() - wait0).Round(time.Millisecond))
			}
			if ctx.Err() != nil {
				attrs = append(attrs, "ctx", ctx.Err().Error())
			}
			s.log.Warn("slow request", attrs...)
		}()
		if heavy {
			t := time.NewTimer(l.queue)
			defer t.Stop()
			select {
			case l.slots <- struct{}{}:
				l.busy.Add(1)
				defer func() { l.busy.Add(-1); <-l.slots }()
			case <-ctx.Done(): // the browser went away, or the deadline passed, while waiting
				slotWait = time.Since(start)
				return
			case <-t.C:
				slotWait = time.Since(start)
				w.Header().Set("Retry-After", "10")
				s.fail(sw, sess, http.StatusServiceUnavailable, "The server is busy with other large pages. Wait a few seconds and reload. Other pages are not affected.")
				return
			}
			slotWait = time.Since(start)
		}
		h(sw, r, sess)
	}
}

// limitWriter turns the error page of a request that ran into its deadline into a clear
// "took too long" answer (503), and keeps the status for the slow-request log.
type limitWriter struct {
	http.ResponseWriter
	ctx     context.Context
	status  int
	swallow bool
}

const tooLongPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Too slow</title></head><body>` +
	`<h1>This page took too long</h1><p>The server stopped the request after its time limit. ` +
	`Other pages are not affected. Wait a minute and reload. If it happens every time, tell the administrator.</p></body></html>`

func (w *limitWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	if code >= 500 && code != http.StatusServiceUnavailable && w.ctx.Err() == context.DeadlineExceeded {
		code, w.swallow = http.StatusServiceUnavailable, true
		w.Header().Set("Retry-After", "60")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Del("Content-Length")
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
	if w.swallow {
		_, _ = w.ResponseWriter.Write([]byte(tooLongPage))
	}
}

func (w *limitWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.swallow {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *limitWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
