package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestParkHostPages(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	park := func() url.Values { return url.Values{"reason": {"off on purpose"}} }
	if w := e.postForm(t, uAViewer, "/hosts/alpha-db/park", park()); w.Code != http.StatusForbidden {
		t.Errorf("viewer: %d, want 403", w.Code)
	}
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/alpha-db/park", park()); w.Code != http.StatusNotFound {
		t.Errorf("out of scope: %d, want 404", w.Code)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/park", url.Values{"reason": {" "}}); w.Code != http.StatusBadRequest {
		t.Errorf("no reason: %d, want 400", w.Code)
	}
	if _, body := e.get(t, uAAdmin, "/hosts/alpha-db/facts"); !strings.Contains(body, `action="/hosts/alpha-db/park"`) {
		t.Error("the host page has no park form")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/park", park()); w.Code != http.StatusSeeOther {
		t.Fatalf("park: %d %s", w.Code, w.Body)
	}
	if code, body := e.get(t, uAAdmin, "/hosts/alpha-db"); code != http.StatusOK || !strings.Contains(body, "This host is parked.") ||
		!strings.Contains(body, "off on purpose") || !strings.Contains(body, `action="/hosts/alpha-db/unpark"`) {
		t.Errorf("parked page: %d %s", code, body)
	}
	if _, body := e.get(t, uAViewer, "/hosts/alpha-db"); strings.Contains(body, "/unpark") || strings.Contains(body, "/purge") {
		t.Error("a viewer sees an action of the parked page")
	}
	for _, path := range []string{"/hosts", "/hosts?state=parked"} {
		if _, body := e.get(t, uAAdmin, path); !strings.Contains(body, "Parked hosts (1)") {
			t.Errorf("%s: no parked list", path)
		}
	}
	if _, body := e.get(t, hdr("b-admin@x", "pw-b-admin"), "/hosts"); strings.Contains(body, "Parked hosts") {
		t.Error("another tenant sees the parked host")
	}
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/alpha-db/unpark", url.Values{}); w.Code != http.StatusNotFound {
		t.Errorf("unpark out of scope: %d, want 404", w.Code)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/purge", purgeForm("alpha-db")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Wait for the next inventory update") {
		t.Errorf("purge before the update: %d %s", w.Code, w.Body)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/unpark", url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("unpark: %d %s", w.Code, w.Body)
	}
	if _, body := e.get(t, uAAdmin, "/hosts/alpha-db"); strings.Contains(body, "This host is parked.") {
		t.Error("still parked")
	}
}
