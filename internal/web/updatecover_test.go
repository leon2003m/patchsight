package web

import (
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/updatecover"
)

// fakeCover answers by host name; unknown names are NotCovered.
type fakeCover map[string]updatecover.State

func (f fakeCover) Verdict(h updatecover.HostID) updatecover.Verdict {
	st, ok := f[h.Name]
	if !ok {
		st = updatecover.NotCovered
	}
	return updatecover.Verdict{State: st, Reason: "reason for " + h.Name}
}

func TestUpdateCoverageOffShowsNothing(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for _, p := range []string{"/hosts", "/hosts?update=missing", "/hosts/alpha-web"} {
		b := do(e.env, "GET", p, uGViewer, nil).Body.String()
		for _, s := range []string{"Auto-update", "Automatic update", "auto-update", "updcov", `name="update"`} {
			if strings.Contains(b, s) {
				t.Errorf("%s shows %q with the feature off", p, s)
			}
		}
	}
	// the filter is ignored when off: every host is listed
	if b := do(e.env, "GET", "/hosts?update=missing", uGViewer, nil).Body.String(); !strings.Contains(b, "bravo-web") {
		t.Error("filter applied with the feature off")
	}
}

func TestUpdateCoverageUI(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.updateCover = fakeCover{"alpha-web": updatecover.Covered, "alpha-db": updatecover.NotCovered, "bravo-web": updatecover.Unknown}
	b := do(e.env, "GET", "/hosts", uGViewer, nil).Body.String()
	for _, s := range []string{"Auto-update</a></th>", "NOT COVERED", "covered", "unknown", "/hosts?update=missing"} {
		if !strings.Contains(b, s) {
			t.Errorf("hosts page lacks %q", s)
		}
	}
	// bravo-db, orphan-x, ambig-x and alpha-db are not covered
	if !strings.Contains(b, "4 host(s) not covered by the automatic update") {
		t.Errorf("count missing")
	}
	m := do(e.env, "GET", "/hosts?update=missing", uGViewer, nil).Body.String()
	if !strings.Contains(m, "alpha-db") || strings.Contains(m, "alpha-web</a>") || strings.Contains(m, "bravo-web</a>") {
		t.Error("missing filter wrong")
	}
	u := do(e.env, "GET", "/hosts?update=unknown", uGViewer, nil).Body.String()
	if !strings.Contains(u, "bravo-web</a>") || strings.Contains(u, "alpha-db</a>") {
		t.Error("unknown filter wrong")
	}
	h := do(e.env, "GET", "/hosts/alpha-db", uGViewer, nil).Body.String()
	if !strings.Contains(h, "Automatic update") || !strings.Contains(h, "reason for alpha-db") {
		t.Error("host page lacks the verdict")
	}
}

// The count, the filter and the reasons only ever cover the user's own hosts.
func TestLeakUpdateCoverage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.updateCover = fakeCover{} // everything NOT COVERED
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, rq := range e.walk(t) {
			if rq.method != http.MethodGet {
				continue
			}
			w := do(e.env, rq.method, rq.path, h, nil)
			body := stripEcho(w.Body.String(), rq.path)
			for _, bad := range e.otherSide() {
				if strings.Contains(body, bad) {
					t.Errorf("%s GET %s (%d) leaks %q", name, rq.path, w.Code, bad)
				}
			}
		}
		b := do(e.env, "GET", "/hosts?update=missing", h, nil).Body.String()
		if !strings.Contains(b, "2 host(s) not covered") || !strings.Contains(b, "alpha-web") || !strings.Contains(b, "alpha-db") {
			t.Errorf("%s: own count wrong", name)
		}
		if w := do(e.env, "GET", "/hosts/bravo-web", h, nil); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "reason for") {
			t.Errorf("%s: other tenant's host page: %d", name, w.Code)
		}
	}
}
