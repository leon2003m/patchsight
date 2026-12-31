package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func limitsServer(t *testing.T, slots int, timeout, queue time.Duration) (*Server, *bytes.Buffer) {
	t.Helper()
	e := setup(t, false)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&lockedWriter{w: &logs}, nil))
	e.srv.limits = &reqLimits{timeout: timeout, slots: make(chan struct{}, slots), queue: queue, slowAt: 50 * time.Millisecond}
	return e.srv, &logs
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// Heavy pages share the slots. A heavy request that finds no slot gets the busy page, and the front page
// does not wait for the slots at all.
func TestHeavySlotsNeverBlockTheFrontPage(t *testing.T) {
	s, logs := limitsServer(t, 2, 5*time.Second, 100*time.Millisecond)
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	slow := s.limited(func(w http.ResponseWriter, r *http.Request, _ Session) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	})
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slow(httptest.NewRecorder(), httptest.NewRequest("GET", "/packages", nil), Session{})
		}()
	}
	<-started
	<-started
	// all slots are taken: a third heavy request is refused after the queue time
	rec := httptest.NewRecorder()
	slow(rec, httptest.NewRequest("GET", "/proposals", nil), Session{})
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "busy") {
		t.Errorf("third heavy request: %d %q", rec.Code, rec.Body.String())
	}
	// the front page does not use a slot
	t0 := time.Now()
	rec = httptest.NewRecorder()
	s.limited(func(w http.ResponseWriter, r *http.Request, _ Session) { w.WriteHeader(http.StatusOK) })(rec, httptest.NewRequest("GET", "/", nil), Session{})
	if rec.Code != http.StatusOK || time.Since(t0) > 50*time.Millisecond {
		t.Errorf("front page: %d after %v", rec.Code, time.Since(t0))
	}
	close(release)
	wg.Wait()
	if !strings.Contains(logs.String(), "slow request") || !strings.Contains(logs.String(), "path=/packages") {
		t.Errorf("no slow request line:\n%s", logs.String())
	}
}

// A request that runs into the deadline gets the "took too long" page (503), and the handler sees the cancelled context.
func TestRequestDeadlineGivesCleanPage(t *testing.T) {
	s, _ := limitsServer(t, 2, 80*time.Millisecond, time.Second)
	var sawCancel bool
	h := s.limited(func(w http.ResponseWriter, r *http.Request, sess Session) {
		<-r.Context().Done()
		sawCancel = r.Context().Err() != nil
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
	})
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("GET", "/packages", nil), Session{})
	if !sawCancel || rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "took too long") || rec.Header().Get("Retry-After") == "" {
		t.Errorf("deadline: cancel %v, code %d, body %q", sawCancel, rec.Code, rec.Body.String())
	}
}

// A browser that goes away while its request waits for a slot does not keep the slot queue busy.
func TestAbandonedRequestLeavesTheQueue(t *testing.T) {
	s, _ := limitsServer(t, 1, 5*time.Second, 5*time.Second)
	s.limits.slots <- struct{}{} // the only slot is taken
	ran := false
	h := s.limited(func(http.ResponseWriter, *http.Request, Session) { ran = true })
	req := httptest.NewRequest("GET", "/packages", nil)
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	done := make(chan struct{})
	go func() { h(httptest.NewRecorder(), req, Session{}); close(done) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the abandoned request still waits")
	}
	if ran {
		t.Error("the handler ran without a slot")
	}
}
