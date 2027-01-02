package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// An empty "Update available" column must not read as "no updates" when the host
// did not deliver current apt data.
func TestSoftwareTabSaysWhenAptDataIsNotReported(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	pk := []inventory.Package{{Name: "curl", Version: "1", Arch: "amd64"}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "host001.example.org", ZabbixID: "1", PackagesAt: time.Now(), Packages: pk, Stale: []string{"patchsight.apt.upgradable"}},
		{Name: "host002.example.org", ZabbixID: "2", PackagesAt: time.Now(), Packages: pk},
	}); err != nil {
		t.Fatal(err)
	}
	bad := do(e, "GET", "/hosts/host001.example.org/software", viewer, nil).Body.String()
	if !strings.Contains(bad, "Update data not reported by the host") || !strings.Contains(bad, "not reported by the host</span>") {
		t.Error("stale apt item: the page does not say that the data is not reported")
	}
	ok := do(e, "GET", "/hosts/host002.example.org/software", viewer, nil).Body.String()
	if strings.Contains(ok, "not reported by the host") {
		t.Error("current apt data: the page claims it is not reported")
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if n := strings.Count(list, "the apt update data is missing, stale or incomplete"); n == 0 {
		t.Error("host list: the Data column does not say that the apt data is not reported")
	} else if !strings.Contains(list, "incomplete</span>") {
		t.Error("host list: the host without apt data is not marked incomplete")
	}
}

// A foreign-architecture upgrade shows on the row of that architecture only, and the software tab of a host
// with a partial list says that the column and the count are not complete.
func TestSoftwareTabForeignArchAndPartialList(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	pk := []inventory.Package{{Name: "libfoo", Version: "1", Arch: "amd64"}, {Name: "libfoo", Version: "1", Arch: "i386"}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "host001.example.org", ZabbixID: "1", PackagesAt: time.Now(), Packages: pk,
			Upgradable: []inventory.Upgradable{{Name: "libfoo:i386", Current: "1", Candidate: "7.7-foreign"}}},
		{Name: "host002.example.org", ZabbixID: "2", PackagesAt: time.Now(), Packages: pk, Truncated: []string{"patchsight.apt.upgradable"},
			Cuts:       []store.ItemCut{{Item: "patchsight.apt.upgradable", Code: store.CutBadLines, N: 1}},
			Upgradable: []inventory.Upgradable{{Name: "libfoo", Current: "1", Candidate: "2"}}},
	}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/host001.example.org/software?origin=upgradable", viewer, nil).Body.String()
	if n := strings.Count(body, `data-label="Update available">7.7-foreign`); n != 1 {
		t.Errorf("foreign candidate shown on %d rows, want 1", n)
	}
	if strings.Contains(body, "Upgradable (incomplete)") {
		t.Error("complete list is labelled incomplete")
	}
	part := do(e, "GET", "/hosts/host002.example.org/software", viewer, nil).Body.String()
	for _, want := range []string{"count are not complete", "Upgradable (incomplete)"} {
		if !strings.Contains(part, want) {
			t.Errorf("partial list: page lacks %q", want)
		}
	}
	host := do(e, "GET", "/hosts/host002.example.org", viewer, nil).Body.String()
	if !strings.Contains(host, "1 row of the update list could not be read") || strings.Contains(host, "Update the agent scripts and check") {
		t.Error("host page: wrong text for rejected update rows")
	}
}

// The "updates" filter counts like the start page: a partial list is unknown, not a host with updates.
func TestUpdatesFilterLeavesOutUnknown(t *testing.T) {
	t.Parallel()
	h := store.HostSummary{Upgradable: 3}
	if !h.MatchesState(store.StateFilterUpdates) {
		t.Fatal("known list with updates does not match")
	}
	h.TruncatedItems = []string{"patchsight.apt.upgradable"}
	if h.MatchesState(store.StateFilterUpdates) {
		t.Error("partial list matches the updates filter")
	}
}
