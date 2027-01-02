package web

import (
	"context"
	"errors"
	"strings"
	"testing"

	"patchsight/internal/store"
)

type startPageFails struct{ webStore }

func (startPageFails) StartPageScoped(context.Context, store.Scope) (store.StartPage, error) {
	return store.StartPage{}, errors.New("boom")
}

// A coverage count that cannot be read is unknown: the fix lists warn and do not drop the note.
func TestNotFullNoteOnReadError(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.store = startPageFails{e.srv.store}
	for _, path := range []string{"/fix", "/vulns"} {
		w := do(e.env, "GET", path, uGAdmin, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `id="not-full"`) || !strings.Contains(w.Body.String(), "host coverage could not be read") {
			t.Errorf("%s: code %d, the unknown coverage is not shown", path, w.Code)
		}
	}
}

// Without the SQL order (the Go fallback) a page past the end is clamped in the pager too.
func TestHostsPagerClampedInGoFallback(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.store = struct{ webStore }{e.srv.store} // hides the optional HostsOrderPage
	b := do(e.env, "GET", "/hosts?page=999", uGAdmin, nil).Body.String()
	if strings.Contains(b, "Page 999") || strings.Contains(b, "page=998") || !strings.Contains(b, "<table") {
		t.Errorf("the pager keeps the page past the end: %s", b)
	}
}
