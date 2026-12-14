package web

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Most hosts first: a package on three hosts leads, though its name sorts last.
func TestPackagesDefaultOrderMostHostsFirst(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	snap := func(name, id string, ps ...inventory.Package) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: id, PackagesAt: time.Now(), Packages: ps}
	}
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		snap("h1", "1", pk("aaa-single", "1", "aaa-single"), pk("zzz-common", "1", "zzz-common")),
		snap("h2", "2", pk("zzz-common", "1", "zzz-common"), pk("mmm-two", "1", "mmm-two")),
		snap("h3", "3", pk("zzz-common", "1", "zzz-common"), pk("mmm-two", "1", "mmm-two")),
	})
	if err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/packages", viewer, nil).Body.String()
	z, m, a := strings.Index(b, ">zzz-common<"), strings.Index(b, ">mmm-two<"), strings.Index(b, ">aaa-single<")
	if z < 0 || m < 0 || a < 0 || !(z < m && m < a) {
		t.Errorf("order wrong: zzz=%d mmm=%d aaa=%d", z, m, a)
	}
	n := do(e, "GET", "/packages?sort=name", viewer, nil).Body.String()
	z, m, a = strings.Index(n, ">zzz-common<"), strings.Index(n, ">mmm-two<"), strings.Index(n, ">aaa-single<")
	if !(a < m && m < z) {
		t.Errorf("sort=name order wrong: zzz=%d mmm=%d aaa=%d", z, m, a)
	}
	if !strings.Contains(b, `aria-label="Kind filter"`) {
		t.Error("kind segment links missing")
	}
}

func TestShortDigest(t *testing.T) {
	t.Parallel()
	full := "sha256:" + strings.Repeat("ab12", 16)
	if got := shortDigest("reg/app@" + full); got != "reg/app@sha256:ab12ab12ab12…" {
		t.Errorf("got %q", got)
	}
	if got := shortDigest("reg/app:1"); got != "reg/app:1" {
		t.Errorf("got %q", got)
	}
}

func TestContainersPageShortensDigests(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	d1 := "sha256:" + strings.Repeat("c", 64)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app", ImageRef: "reg/app:1", ImageDigest: d1, State: "running", ScanRef: "reg/app@" + d1}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/containers", viewer, nil).Body.String()
	if !strings.Contains(b, `title="`+d1+`"`) || !strings.Contains(b, "sha256:cccccccccccc…") {
		t.Error("digest not shortened with the full value in title")
	}
	if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(b, `title="`+d1+`"`, ""), `/images/`+d1, ""), d1) {
		t.Error("full digest still rendered in the page text")
	}
}

func TestProposalsColumnOrderWithoutRank(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	withProposal(t, e)
	b := do(e, "GET", "/proposals", viewer, nil).Body.String()
	hdr := regexp.MustCompile(`(?s)<th[^>]*>(.*?)</th>`).FindAllStringSubmatch(b[strings.Index(b, "<table"):], -1)
	var got []string
	for _, h := range hdr {
		// the headers are server-side sort links (an arrow marks the active column)
		txt := strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(h[1], ""))
		got = append(got, strings.TrimSpace(strings.TrimRight(txt, "▲▼ ")))
	}
	want := []string{"State", "Host", "ID", "Updated", "Fix"}
	if len(got) < len(want) {
		t.Fatalf("headers %v", got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("headers %v, want prefix %v", got, want)
		}
	}
	for _, h := range got {
		if h == "#" {
			t.Error("# column still there")
		}
	}
}

func TestAssetsReviewWordingCapAndHowTo(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	var fs []store.AssetFinding
	for i := 0; i < 12; i++ {
		fs = append(fs, store.AssetFinding{AssetID: "alpha-fw", VulnID: fmt.Sprintf("CVE-2026-91%02d", i), Source: "nvd",
			State: store.AssetAssess, Severity: "HIGH", Reason: "many"})
	}
	if err := e.st.ReplaceAssetFindings(context.Background(), "alpha-fw", fs); err != nil {
		t.Fatal(err)
	}
	b := do(e.env, "GET", "/assets", uAViewer, nil).Body.String()
	if strings.Contains(b, ">never<") || !strings.Contains(b, "no review yet") {
		t.Error("review wording")
	}
	if !strings.Contains(b, "9 more of 12 CVEs") || !strings.Contains(b, "<details") {
		t.Error("asset CVE list not capped into details")
	}
	if !strings.Contains(b, "Add an asset") || !strings.Contains(b, "assets_file") {
		t.Error("how-to note missing")
	}
	// the capped rows still hold every CVE
	for _, f := range fs {
		if !strings.Contains(b, f.VulnID) {
			t.Errorf("%s lost", f.VulnID)
		}
	}
	vis := b[:strings.Index(b, "<details class=\"more\">")]
	if strings.Contains(vis, "CVE-2026-9103") {
		t.Error("fourth CVE visible outside the details element")
	}
}
