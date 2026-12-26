package archsec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func fixture(t *testing.T) []store.ArchEntry {
	t.Helper()
	f, err := os.Open("testdata/tracker.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := ParseTracker(f)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func byPkg(rows []store.ArchEntry) map[string][]store.ArchEntry {
	m := map[string][]store.ArchEntry{}
	for _, r := range rows {
		m[r.Pkg] = append(m[r.Pkg], r)
	}
	return m
}

func TestParseTrackerFixture(t *testing.T) {
	rows := fixture(t)
	m := byPkg(rows)
	// AVG-2812 names four packages: one row each.
	for _, p := range []string{"poppler", "poppler-glib", "poppler-qt5", "poppler-qt6"} {
		if len(m[p]) != 1 || m[p][0].AVG != "AVG-2812" || m[p][0].Fixed != "22.08.0-2" || m[p][0].Affected != "22.08.0-1" {
			t.Errorf("%s: %+v", p, m[p])
		}
	}
	pam := m["pam"][0]
	if pam.Status != "Vulnerable" || pam.Fixed != "" || pam.Severity != "HIGH" || pam.Kind != "arbitrary filesystem access" || !slices.Equal(pam.Issues, []string{"CVE-2025-6020"}) {
		t.Errorf("pam: %+v", pam)
	}
	if v := m["vim"][0]; v.Status != "Unknown" || v.Severity != "UNKNOWN" || len(v.Issues) != 13 {
		t.Errorf("vim: %+v", v)
	}
}

func TestParseTrackerRejects(t *testing.T) {
	good := `{"name":"AVG-1","packages":["bash"],"status":"Fixed","severity":"High","type":"denial of service","affected":"1-1","fixed":"1-2","ticket":null,"issues":["CVE-2024-0001"],"advisories":[]}`
	if _, err := ParseTracker(strings.NewReader("[" + good + "]")); err != nil {
		t.Fatalf("good: %v", err)
	}
	for name, in := range map[string]string{
		"empty":            `[]`,
		"not an array":     `{}`,
		"not json":         `<html>`,
		"trailing data":    `[` + good + `] x`,
		"bad name":         strings.Replace(good, `AVG-1`, `AVG-x`, 1),
		"duplicate name":   `[` + good + `,` + good + `]`,
		"no package":       strings.Replace(good, `["bash"]`, `[]`, 1),
		"bad package":      strings.Replace(good, `"bash"`, `"ba sh"`, 1),
		"bad package 2":    strings.Replace(good, `"bash"`, `"-bash"`, 1),
		"bad cve":          strings.Replace(good, `CVE-2024-0001`, `CVE-24-1`, 1),
		"bad status":       strings.Replace(good, `"Fixed"`, `"Fixed;x"`, 1),
		"bad severity":     strings.Replace(good, `"High"`, `"<b>"`, 1),
		"bad fixed":        strings.Replace(good, `"1-2"`, `"1 2"`, 1),
		"bad affected":     strings.Replace(good, `"1-1"`, `"$(x)"`, 1),
		"wrong field type": strings.Replace(good, `["bash"]`, `"bash"`, 1),
	} {
		if strings.HasPrefix(in, `{"name"`) { // one group: put it in an array
			in = "[" + in + "]"
		}
		if _, err := ParseTracker(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown but well formed status and severity words are kept, not refused.
	rows, err := ParseTracker(strings.NewReader("[" + strings.Replace(strings.Replace(good, `"Fixed"`, `"Needs review"`, 1), `"High"`, `"Extreme"`, 1) + "]"))
	if err != nil || len(rows) != 1 || rows[0].Status != "Needs review" || rows[0].Severity != "EXTREME" {
		t.Errorf("%+v %v", rows, err)
	}
}

func pk(name, ver string) inventory.Package {
	return inventory.Package{Name: name, Version: ver, Arch: "x86_64", SourceName: name, SourceVersion: ver}
}

func TestMatch(t *testing.T) {
	m := byPkg(fixture(t))
	pkgs := []inventory.Package{
		pk("pam", "1.7.0-2"),                   // Vulnerable, no fix: finding without fixed version
		pk("libxml2", "1:2.14.4-1"),            // Vulnerable, no fix
		pk("vim", "9.0.1224-1"),                // status Unknown, fixed 9.0.1225-1: matched
		pk("minizip", "1:1.3.0-1"),             // epoch in the fixed version, older
		pk("freerdp", "2.6.0-1"),               // no epoch is epoch 0: older than 2:2.7.0-1
		pk("poppler-glib", "22.08.0-1"),        // one of four packages of a group
		pk("php-legacy", "8.3.35-1"),           // Critical, fixed
		pk("gnome-remote-desktop", "42.1.0-1"), // Not affected: never
		pk("bash", "5.2.037-2"),                // not in the tracker: nothing
	}
	fs := Match(pkgs, m)
	got := map[string]store.Finding{}
	for _, f := range fs {
		got[f.Pkg+"/"+f.VulnID] = f
		if f.Ecosystem != store.EcoDeb || f.SourceName != f.Pkg || f.SourceVersion != f.Installed || !strings.HasPrefix(f.URL, "https://security.archlinux.org/AVG-") {
			t.Errorf("finding shape: %+v", f)
		}
	}
	if f, ok := got["pam/CVE-2025-6020"]; !ok || f.FixedVersion != "" || f.Status != "affected" || f.Severity != "HIGH" || f.Impact != "other" {
		t.Errorf("pam: %+v", f)
	}
	if _, ok := got["libxml2/CVE-2025-49794"]; !ok || len(fs) < 4 {
		t.Errorf("libxml2: %d findings", len(fs))
	}
	if f, ok := got["vim/CVE-2023-0433"]; !ok || f.FixedVersion != "9.0.1225-1" || f.Status != "fixed" || f.Severity != "UNKNOWN" {
		t.Errorf("vim: %+v", f)
	}
	if f := got["minizip/"+m["minizip"][0].Issues[0]]; f.FixedVersion != "1:1.3.1-1" {
		t.Errorf("minizip: %+v", f)
	}
	if f := got["freerdp/"+m["freerdp"][0].Issues[0]]; f.FixedVersion != "2:2.7.0-1" {
		t.Errorf("freerdp: %+v", f)
	}
	if f := got["poppler-glib/"+m["poppler-glib"][0].Issues[0]]; f.FixedVersion != "22.08.0-2" {
		t.Errorf("poppler-glib: %+v", f)
	}
	if f := got["php-legacy/"+m["php-legacy"][0].Issues[0]]; f.Severity != "CRITICAL" || f.FixedVersion != "8.3.36-1" {
		t.Errorf("php-legacy: %+v", f)
	}
	for k := range got {
		if strings.HasPrefix(k, "gnome-remote-desktop/") || strings.HasPrefix(k, "bash/") {
			t.Errorf("must not match: %s", k)
		}
	}

	// The fixed version itself, and newer ones, are clean.
	clean := Match([]inventory.Package{pk("minizip", "1:1.3.1-1"), pk("freerdp", "2:2.7.0-1"), pk("vim", "9.0.1225-1"), pk("vim", "9.1.0-1"), pk("php-legacy", "8.3.36-2")}, m)
	if len(clean) != 0 {
		t.Errorf("fixed versions must not match: %+v", clean)
	}
}

func TestMatchGroupRules(t *testing.T) {
	e := func(avg, status, fixed string, issues ...string) store.ArchEntry {
		return store.ArchEntry{AVG: avg, Pkg: "foo", Status: status, Severity: "HIGH", Fixed: fixed, Issues: issues}
	}
	p := []inventory.Package{pk("foo", "1.0-1")}
	one := func(entries ...store.ArchEntry) []store.Finding {
		return Match(p, map[string][]store.ArchEntry{"foo": entries})
	}

	// Two groups name the same CVE: the later fix wins; no fix beats a fix.
	fs := one(e("AVG-1", "Fixed", "1.1-1", "CVE-2024-0001"), e("AVG-2", "Fixed", "1.2-1", "CVE-2024-0001"))
	if len(fs) != 1 || fs[0].FixedVersion != "1.2-1" {
		t.Errorf("newest fix: %+v", fs)
	}
	fs = one(e("AVG-1", "Fixed", "1.1-1", "CVE-2024-0001"), e("AVG-2", "Vulnerable", "", "CVE-2024-0001"))
	if len(fs) != 1 || fs[0].FixedVersion != "" {
		t.Errorf("no fix wins: %+v", fs)
	}
	fs = one(e("AVG-2", "Vulnerable", "", "CVE-2024-0001"), e("AVG-1", "Fixed", "1.1-1", "CVE-2024-0001"))
	if len(fs) != 1 || fs[0].FixedVersion != "" {
		t.Errorf("no fix wins, other order: %+v", fs)
	}
	// A group without CVE ids is named by its AVG id.
	fs = one(e("AVG-7", "Vulnerable", ""))
	if len(fs) != 1 || fs[0].VulnID != "AVG-7" {
		t.Errorf("no cve: %+v", fs)
	}
	// Not affected never matches; Unknown without a fixed version does not match; an unknown status word with a
	// fix or without one does (a false alarm beats a missed vulnerability).
	if fs := one(e("AVG-1", "Not affected", "", "CVE-2024-0001"), e("AVG-2", "not affected", "2.0-1", "CVE-2024-0002"), e("AVG-3", "Unknown", "", "CVE-2024-0003")); len(fs) != 0 {
		t.Errorf("must not match: %+v", fs)
	}
	if fs := one(e("AVG-1", "Needs review", "", "CVE-2024-0001")); len(fs) != 1 {
		t.Errorf("a new status word must still match: %+v", fs)
	}
	// Testing: the fix is not in the stable repository.
	fs = one(e("AVG-1", "Testing", "1.1-1", "CVE-2024-0001"))
	if len(fs) != 1 || fs[0].FixedVersion != "" || !strings.Contains(fs[0].Title, "testing") {
		t.Errorf("testing: %+v", fs)
	}
	// No lower bound: an older version than "affected" is as vulnerable.
	old := e("AVG-1", "Fixed", "3.0-1", "CVE-2024-0001")
	old.Affected = "2.0-1"
	if fs := one(old); len(fs) != 1 {
		t.Errorf("older than affected must match: %+v", fs)
	}
	// Deterministic order.
	fs = one(e("AVG-1", "Vulnerable", "", "CVE-2024-0009", "CVE-2024-0002"))
	if fs[0].VulnID != "CVE-2024-0002" {
		t.Errorf("order: %+v", fs)
	}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// serve returns a server that sends body, and the number of requests it got.
func serve(t *testing.T, status int, body []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestRefresher(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	body, err := os.ReadFile("testdata/tracker.json")
	if err != nil {
		t.Fatal(err)
	}
	srv, hits := serve(t, 200, body)
	// The store stamps last_try with the real clock, so the fake clock must start at the real time.
	now := time.Now().UTC()
	r := &Refresher{Store: st, URL: srv.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: quiet(), Now: func() time.Time { return now }}
	r.Once(ctx)
	if hits.Load() != 1 {
		t.Fatalf("requests: %d", hits.Load())
	}
	m, version, err := st.ArchTracker(ctx)
	if err != nil || version == "" || len(m["pam"]) != 1 || len(m["poppler"]) != 1 {
		t.Fatalf("stored: %v %q %v", len(m), version, err)
	}
	if s := mustState(t, st); s.Rows == 0 || s.DataDate != now.Format(time.DateOnly) || s.Error != "" || s.LastOK == "" {
		t.Errorf("state: %+v", s)
	}
	// Not due yet: no second request.
	r.Once(ctx)
	if hits.Load() != 1 {
		t.Errorf("downloaded again too early: %d", hits.Load())
	}

	// A bad download keeps the last good data and records the failure.
	bad, _ := serve(t, 200, []byte(`[{"name":"nope"}]`))
	now = now.Add(48 * time.Hour)
	r2 := &Refresher{Store: st, URL: bad.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: quiet(), Now: func() time.Time { return now }}
	r2.Once(ctx)
	m2, _, _ := st.ArchTracker(ctx)
	if len(m2) != len(m) || mustState(t, st).Error == "" {
		t.Errorf("bad feed replaced the data: %d entries, state %+v", len(m2), mustState(t, st))
	}
	// An HTTP error does the same, and so does a non-https URL without allow_http.
	fail, _ := serve(t, 500, nil)
	now = now.Add(48 * time.Hour)
	(&Refresher{Store: st, URL: fail.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: quiet(), Now: func() time.Time { return now }}).Once(ctx)
	if e := mustState(t, st).Error; !strings.Contains(e, "HTTP 500") {
		t.Errorf("error text: %q", e)
	}
	now = now.Add(48 * time.Hour)
	(&Refresher{Store: st, URL: srv.URL, Refresh: 24 * time.Hour, Log: quiet(), Now: func() time.Time { return now }}).Once(ctx)
	if e := mustState(t, st).Error; !strings.Contains(e, "not https") {
		t.Errorf("error text: %q", e)
	}
	if m3, _, _ := st.ArchTracker(ctx); len(m3) != len(m) {
		t.Error("data lost")
	}
}

func TestRefresherSizeCapAndShrink(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	// More bytes than MaxBytes: refused without storing.
	huge := append([]byte(`[`), bytes.Repeat([]byte(" "), MaxBytes+10)...)
	srv, _ := serve(t, 200, huge)
	r := &Refresher{Store: st, URL: srv.URL, Refresh: time.Hour, AllowHTTP: true, Log: quiet()}
	r.Once(ctx)
	if _, v, _ := st.ArchTracker(ctx); v != "" || mustState(t, st).Error == "" {
		t.Errorf("oversized feed stored: %q %+v", v, mustState(t, st))
	}
	// A copy with fewer than half of the stored rows is refused (the guard of every feed).
	var big []store.ArchEntry
	for i := 0; i < 200; i++ {
		big = append(big, store.ArchEntry{AVG: "AVG-" + strings.Repeat("1", 1+i%5) + string(rune('0'+i%10)), Pkg: "p" + strings.Repeat("x", i), Status: "Fixed", Severity: "LOW", Fixed: "2-1"})
	}
	if err := st.ReplaceArchTracker(ctx, big, "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceArchTracker(ctx, big[:10], "2026-12-08"); err == nil {
		t.Error("a feed that lost most rows must be refused")
	}
	if m, _, _ := st.ArchTracker(ctx); len(m) != 200 {
		t.Errorf("rows after refused replace: %d", len(m))
	}
}

func mustState(t *testing.T, st *store.Store) store.FeedState {
	t.Helper()
	s, _, err := st.ArchFeedState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRefresherOffClearsData(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := openStore(t)
	if err := st.ReplaceArchTracker(ctx, fixture(t), "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	(&Refresher{Store: st, URL: "", Log: quiet()}).Run(ctx) // returns at once: the feed is off
	if m, v, _ := st.ArchTracker(ctx); len(m) != 0 || v != "" {
		t.Errorf("data of a feed that is off must go: %d %q", len(m), v)
	}
}

// --- end to end: collector snapshot -> scan -> findings and proposal ---

func seedHost(t *testing.T, st *store.Store, name, osID string, pkgs []inventory.Package, at time.Time) {
	t.Helper()
	osv := inventory.OS{ID: osID, Version: "rolling", Pretty: "Arch Linux"}
	if osID != "arch" {
		osv = inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12 (bookworm)"}
	}
	snap := store.HostSnapshot{Name: name, ZabbixID: "1", OS: osv, Packages: pkgs, PackagesAt: at, SourceID: "default", TenantID: "default"}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
}

func TestScannerEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	seedHost(t, st, "arch1", "arch", []inventory.Package{pk("minizip", "1:1.3.0-1"), pk("pam", "1.7.0-2"), pk("bash", "5.2.037-2")}, now)
	sc := &Scanner{Store: st, StaleAfter: 72 * time.Hour, Log: quiet(), now: func() time.Time { return now }}

	// No tracker data yet: the host is not covered (scan failed), never clean.
	sc.Once(ctx)
	ss, err := st.HostStatus(ctx)
	if err != nil || len(ss) != 1 || ss[0].ScanState != store.ScanFailed || ss[0].CoverageState == store.StateOK {
		t.Fatalf("no data must not look clean: %+v %v", ss, err)
	}

	// With data: findings with a fix, one without, and a proposal for the fixable ones.
	if err := st.ReplaceArchTracker(ctx, fixture(t), "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(20 * time.Minute) // past the retry delay of the failed scan
	sc.Once(ctx)
	fs, err := hostFindings(ctx, st, "arch1")
	if err != nil {
		t.Fatal(err)
	}
	var fixed, unfixed int
	for _, f := range fs {
		if f.FixedVersion == "" {
			unfixed++
		} else {
			fixed++
		}
		if f.Pkg == "bash" {
			t.Errorf("bash has no advisory: %+v", f)
		}
	}
	if fixed == 0 || unfixed != 1 {
		t.Errorf("findings: %d with a fix, %d without: %+v", fixed, unfixed, fs)
	}
	ss, _ = st.HostStatus(ctx)
	if ss[0].ScanState != store.ScanOK || ss[0].Findings == nil || len(ss[0].ScanLimits) != 0 {
		t.Errorf("status: %+v", ss[0])
	}
	props, err := st.ListProposals(ctx, 100)
	if err != nil || len(props) != 1 || props[0].Host != "arch1" {
		t.Errorf("proposals: %+v %v", props, err)
	}

	// The package is updated: the next scan drops the fixed findings.
	seedHost(t, st, "arch1", "arch", []inventory.Package{pk("minizip", "1:1.3.1-1"), pk("pam", "1.7.0-2"), pk("bash", "5.2.037-2")}, now)
	now = now.Add(time.Minute)
	sc.Once(ctx)
	fs, _ = hostFindings(ctx, st, "arch1")
	if len(fs) != 1 || fs[0].Pkg != "pam" {
		t.Errorf("after the update: %+v", fs)
	}

	// The tracker data gets old: the host is flagged (the findings stay).
	now = now.Add(80 * time.Hour)
	sc.Once(ctx)
	ss, _ = st.HostStatus(ctx)
	if ss[0].CoverageState == store.StateOK || !slices.Contains(ss[0].ScanLimits, store.LimitFeedStale) {
		t.Errorf("stale data must limit the coverage: %+v", ss[0])
	}
	if fs, _ := hostFindings(ctx, st, "arch1"); len(fs) != 1 {
		t.Errorf("findings must stay: %+v", fs)
	}
}

// A host that is not Arch Linux is left alone, and the Trivy scanner leaves Arch hosts alone.
func TestScannerSkipsOtherHosts(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	seedHost(t, st, "deb1", "debian", []inventory.Package{pk("minizip", "1:1.3.0-1")}, now)
	if err := st.ReplaceArchTracker(ctx, fixture(t), "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	(&Scanner{Store: st, Log: quiet(), now: func() time.Time { return now }}).Once(ctx)
	if _, known, _ := st.GetScanState(ctx, "deb1"); known {
		t.Error("a Debian host must not be scanned with the Arch tracker")
	}
}

func TestInputHash(t *testing.T) {
	a := inputHash([]inventory.Package{pk("a", "1-1"), pk("b", "2-1")})
	if a != inputHash([]inventory.Package{pk("b", "2-1"), pk("a", "1-1")}) {
		t.Error("the hash must not depend on the order")
	}
	if a == inputHash([]inventory.Package{pk("a", "1-1"), pk("b", "2-2")}) {
		t.Error("a new version must change the hash")
	}
	if !errors.Is(errNoData, errNoData) {
		t.Error("unreachable")
	}
}

func hostFindings(ctx context.Context, st *store.Store, host string) ([]store.Finding, error) {
	fs, _, err := st.ListFindings(ctx, host, "", 1000)
	return fs, err
}

func FuzzParseTracker(f *testing.F) {
	seed, _ := os.ReadFile("testdata/tracker.json")
	f.Add(string(seed))
	f.Add(`[{"name":"AVG-1","packages":["a"],"status":"Fixed","severity":"Low","type":"","affected":null,"fixed":null,"issues":[]}]`)
	f.Add(`[{"name":"AVG-1","packages":["a"],"status":"x","severity":"y","affected":"1","fixed":"2","issues":["CVE-2020-1234"]}]`)
	f.Add(``)
	f.Fuzz(func(t *testing.T, s string) {
		rows, err := ParseTracker(strings.NewReader(s))
		if err != nil {
			return
		}
		for _, r := range rows {
			if !reAVG.MatchString(r.AVG) || !rePkg.MatchString(r.Pkg) || !reWord.MatchString(r.Status) ||
				(r.Fixed != "" && !reVersion.MatchString(r.Fixed)) || (r.Affected != "" && !reVersion.MatchString(r.Affected)) {
				t.Fatalf("invalid row accepted: %+v", r)
			}
			for _, c := range r.Issues {
				if !reCVE.MatchString(c) {
					t.Fatalf("invalid cve accepted: %q", c)
				}
			}
		}
		// Whatever was accepted can be matched without a panic.
		Match([]inventory.Package{pk(rows[0].Pkg, "1.0-1")}, byPkg(rows))
	})
}
