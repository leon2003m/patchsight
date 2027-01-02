package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Old links with kind=dpkg show the same page as kind=os, and the page links with "os" only.
func TestPackageKindDpkgStaysAnInputAlias(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	for _, kind := range []string{"dpkg", "deb", "os"} {
		w := do(e, "GET", "/package?kind="+kind+"&name=libssl3", viewer, nil)
		b := w.Body.String()
		if w.Code != 200 || !strings.Contains(b, `href="/hosts/web-a"`) || strings.Contains(b, "kind=dpkg") || strings.Contains(b, "kind=deb") {
			t.Errorf("kind=%s: %d\n%s", kind, w.Code, b)
		}
	}
	if b := do(e, "GET", "/packages?kind=dpkg", viewer, nil).Body.String(); !strings.Contains(b, "libssl3") {
		t.Errorf("/packages?kind=dpkg is empty:\n%s", b)
	}
}

// The package format at the time of a change is not stored: history rows keep "os" and never take
// the format the host has today (here: reinstalled from Debian to AlmaLinux under the same id).
func TestPackageChangesDoNotTakeTheCurrentFormat(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	for _, snap := range []struct{ os, v string }{{"debian", "1"}, {"debian", "2"}, {"alma", "3"}} {
		if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "h1", ZabbixID: "1", PackagesAt: time.Now(),
			OS: inventory.OS{ID: snap.os, Version: "9"}, Packages: []inventory.Package{pk("bash", snap.v, "bash")}}}); err != nil {
			t.Fatal(err)
		}
	}
	var rep hostReport
	if err := json.Unmarshal(do(e, "GET", "/hosts/h1/report", viewer, nil).Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.PackageChanges) != 2 {
		t.Fatalf("report changes %+v", rep.PackageChanges)
	}
	for _, c := range rep.PackageChanges {
		if c.Kind != store.PackageKindOS {
			t.Errorf("report change %+v, want kind os", c)
		}
	}
	page := do(e, "GET", "/hosts/h1/history?view=pkgs", viewer, nil)
	b := page.Body.String()
	if page.Code != 200 || !strings.Contains(b, "<td>os</td>") || strings.Contains(b, "<td>rpm</td>") {
		t.Errorf("history page %d:\n%s", page.Code, b)
	}
	if !strings.Contains(b, "/package/history?kind=os&amp;name=bash") {
		t.Errorf("the package link lost the kind:\n%s", b)
	}
}

// History rows link to the package page of the package kind, not of the finding ecosystem: a
// vendor-repository finding belongs to the OS package, an application advisory to no kind.
func TestHistoryPackageLinksByKind(t *testing.T) {
	t.Parallel()
	for eco, want := range map[string]string{
		store.EcoNVDCPE:     "/package/history?kind=os&name=p",
		store.PackageKindOS: "/package/history?kind=os&name=p",
		store.EcoGitHubRepo: "/package/history?name=p",
		store.EcoNPM:        "/package/history?kind=npm&name=p",
	} {
		if got := string(histPkgLink("p", eco)); got != want {
			t.Errorf("%s: %s, want %s", eco, got, want)
		}
	}
}
