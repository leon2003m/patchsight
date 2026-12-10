package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestHostsSortedByUpgradable(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	no := false
	up := func(n int) []inventory.Upgradable {
		var u []inventory.Upgradable
		for i := range n {
			u = append(u, inventory.Upgradable{Name: "p" + string(rune('a'+i)), Current: "1", Candidate: "2"})
		}
		return u
	}
	snap := func(name, id string, n int) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: id, RebootRequired: &no, OS: inventory.OS{ID: "debian", Version: "12"}, Upgradable: up(n)}
	}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		snap("aaa-few", "11", 1), snap("mmm-many", "12", 5), snap("zzz-mid", "13", 3), snap("bbb-mid", "14", 3),
	}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	order := []string{"mmm-many", "bbb-mid", "zzz-mid", "aaa-few"}
	last := -1
	for _, h := range order {
		i := strings.Index(body, `href="/hosts/`+h+`"`)
		if i < 0 {
			t.Fatalf("%s not listed", h)
		}
		if i < last {
			t.Errorf("%s out of order (want %v)", h, order)
		}
		last = i
	}
}

func TestFaviconLinkedAndServed(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); !strings.Contains(body, `<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">`) {
		t.Error("favicon link missing")
	}
	w := do(e, "GET", "/static/favicon.svg", viewer, nil)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "svg") {
		t.Errorf("favicon: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
}
