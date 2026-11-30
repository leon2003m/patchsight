package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"patchsight/internal/store"
)

// testPool opens the query_only read pool the way main does, so every web test
// also proves that no GET path writes.
func testPool(t *testing.T, st *store.Store) *store.Store {
	t.Helper()
	rp, err := store.OpenReadPool(st, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Close() })
	return rp
}

// TestReadsDoNotWaitForWriter holds a long write transaction on the writer
// (as an ingest does) and checks that the main pages still answer quickly.
func TestReadsDoNotWaitForWriter(t *testing.T) {
	e := setupMode(t, true, true, "")
	ctx := context.Background()
	if err := e.st.Audit(ctx, "t", "x", "", ""); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- e.st.HoldWriteForTest(ctx, held, release) }()
	<-held
	defer func() { close(release); <-done }()
	h := hdr("a@x", "patchsight-admin")
	for _, p := range []string{"/vulns", "/hosts", "/"} {
		start := time.Now()
		ch := make(chan *httptest.ResponseRecorder, 1)
		go func() { ch <- do(e, "GET", p, h, nil) }()
		var rr *httptest.ResponseRecorder
		select {
		case rr = <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("GET %s still waiting after 2s while the writer was busy", p)
		}
		d := time.Since(start)
		t.Logf("GET %s: %d in %v", p, rr.Code, d)
		if rr.Code != http.StatusOK && rr.Code != http.StatusSeeOther {
			t.Fatalf("GET %s: %d", p, rr.Code)
		}
		if d > time.Second {
			t.Fatalf("GET %s took %v while the writer was busy", p, d)
		}
	}
}
