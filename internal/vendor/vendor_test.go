package vendor

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func newStore(t testing.TB) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func hostSnap(name, osID, ver string) store.HostSnapshot {
	return store.HostSnapshot{Name: name, ZabbixID: name, OS: inventory.OS{ID: osID, Version: ver, Pretty: osID}}
}

// A trimmed copy of the structure of security-tracker.debian.org/tracker/data/json.
const debianFixture = `{
 "openssl": {
  "CVE-2026-0001": {"description":"d","scope":"remote","releases":{
    "bookworm":{"status":"open","repositories":{"bookworm":"3.0.1-1"},"urgency":"low**","nodsa":"Minor issue","nodsa_reason":"no-dsa"},
    "bullseye":{"status":"resolved","fixed_version":"1.1.1w-0","urgency":"not yet assigned"},
    "trixie":{"status":"open","urgency":"medium"}}},
  "CVE-2026-0002": {"releases":{"bookworm":{"status":"open","urgency":"unimportant"}}},
  "TEMP-0000001-ABCDEF": {"releases":{"bookworm":{"status":"open","urgency":"unimportant"}}}
 },
 "curl": {
  "CVE-2026-0003": {"releases":{"bookworm":{"status":"open","urgency":"low","nodsa":"Not worth a DSA","nodsa_reason":"ignored"}}},
  "CVE-2026-0004": {"releases":{"bookworm":{"status":"open","urgency":"low","nodsa":"wait for point release","nodsa_reason":"postponed"}}},
  "CVE-2026-0005": {"releases":{"bookworm":{"status":"resolved","fixed_version":"0"}}},
  "CVE-2026-0006": {"releases":{"bookworm":{"status":"undetermined"}}},
  "CVE-2026-0007": {"releases":{"bookworm":{"status":"open","urgency":"end-of-life"}}},
  "CVE-2026-0008": {"releases":"not-an-object"}
 },
 "Bad Pkg!": {"CVE-2026-0009": {"releases":{"bookworm":{"status":"open","urgency":"unimportant"}}}}
}`

func TestParseDebianMapping(t *testing.T) {
	res, err := ParseDebian(strings.NewReader(debianFixture), map[string]bool{"bookworm": true, "bullseye": true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Rows {
		got[r.Release+"/"+r.Pkg+"/"+r.CVE] = r.Verdict
		if r.URL != "https://security-tracker.debian.org/tracker/"+r.CVE || r.Source != "debian" {
			t.Errorf("row %+v", r)
		}
	}
	want := map[string]string{
		"bookworm/openssl/CVE-2026-0001": store.VerdictMinor, // no-dsa "Minor issue"
		"bookworm/openssl/CVE-2026-0002": store.VerdictMinor, // urgency unimportant
		"bookworm/curl/CVE-2026-0003":    store.VerdictWontFix,
		"bookworm/curl/CVE-2026-0004":    store.VerdictDeferred,
		"bookworm/curl/CVE-2026-0005":    store.VerdictNotAffected,
		"bookworm/curl/CVE-2026-0007":    store.VerdictWontFix,
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if res.Skipped != 1 {
		t.Errorf("skipped %d, want 1 (the entry with a wrong value type)", res.Skipped)
	}
	for _, r := range res.Rows {
		if r.CVE == "CVE-2026-0001" && (r.Note != "Minor issue" || r.RawState != "open, no-dsa") {
			t.Errorf("note %+v", r)
		}
		if r.CVE == "CVE-2026-0003" && r.Note != "Not worth a DSA" {
			t.Errorf("ignored note %+v", r)
		}
	}
	// only wanted releases
	res, _ = ParseDebian(strings.NewReader(debianFixture), map[string]bool{"trixie": true})
	if len(res.Rows) != 0 {
		t.Errorf("trixie plain open entry must not be stored: %+v", res.Rows)
	}
}

func TestParseDebianMalformed(t *testing.T) {
	for name, in := range map[string]string{
		"empty":      ``,
		"truncated":  `{"a":{"CVE-2026-0001":{"releases":{"bookworm":{"status":"open"`,
		"not json":   `<html>`,
		"array":      `[1,2]`,
		"no pkgs":    `{}`,
		"trailing":   `{"a":{}} {"b":{}}`,
		"pkg scalar": `{"a":1}`,
	} {
		if _, err := ParseDebian(strings.NewReader(in), map[string]bool{"bookworm": true}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestHostileNotesAreCleaned(t *testing.T) {
	long := strings.Repeat("A", 5000)
	in := fmt.Sprintf(`{"p":{"CVE-2026-0001":{"releases":{"bookworm":{"status":"open","nodsa":"<script>alert(1)</script>\u0000\u001b[31m\u202e evil\n\r\t%s","nodsa_reason":"ignored"}}}}}`, long)
	res, err := ParseDebian(strings.NewReader(in), map[string]bool{"bookworm": true})
	if err != nil || len(res.Rows) != 1 {
		t.Fatal(err, res)
	}
	n := res.Rows[0].Note
	if len([]rune(n)) > maxNoteRunes+1 {
		t.Errorf("note not capped: %d", len([]rune(n)))
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || r == 0x202e {
			t.Errorf("control character %U kept", r)
		}
	}
	if CleanText("a\xffb", 10) != "a b" {
		t.Errorf("invalid utf8: %q", CleanText("a\xffb", 10))
	}
}

func TestParseRedHat(t *testing.T) {
	doc := `{"name":"CVE-2026-1111","threat_severity":"Moderate","statement":"Not exploitable <b>in practice</b>.","package_state":[
	 {"product_name":"Red Hat Enterprise Linux 8","fix_state":"Will not fix","package_name":"kernel","cpe":"cpe:/o:redhat:enterprise_linux:8"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Fix deferred","package_name":"httpd:2.4/httpd","cpe":"cpe:/a:redhat:enterprise_linux:9"},
	 {"product_name":"Red Hat Enterprise Linux 7","fix_state":"Out of support scope","package_name":"bash","cpe":"cpe:/o:redhat:enterprise_linux:7"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Affected","package_name":"zlib","cpe":"cpe:/o:redhat:enterprise_linux:9"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Not affected","package_name":"sudo","cpe":"cpe:/o:redhat:enterprise_linux:9"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Under investigation","package_name":"vim","cpe":"cpe:/o:redhat:enterprise_linux:9"},
	 {"product_name":"OpenShift Container Platform 4","fix_state":"Affected","package_name":"x","cpe":"cpe:/a:redhat:openshift:4"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Affected","package_name":"../../etc/passwd x","cpe":"cpe:/o:redhat:enterprise_linux:9"}]}`
	rows, err := ParseRedHat(strings.NewReader(doc), "CVE-2026-1111")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Release+"/"+r.Pkg] = r.Verdict
		if r.URL != "https://access.redhat.com/security/cve/cve-2026-1111" {
			t.Errorf("url %q", r.URL)
		}
	}
	want := map[string]string{"8/kernel": "will_not_fix", "9/httpd": "deferred", "7/bash": "will_not_fix", "9/zlib": "affected", "9/sudo": "not_affected"}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q want %q", k, got[k], v)
		}
	}
	// threat severity Low turns Affected into minor
	low := strings.Replace(doc, `"Moderate"`, `"Low"`, 1)
	rows, _ = ParseRedHat(strings.NewReader(low), "CVE-2026-1111")
	for _, r := range rows {
		if r.Pkg == "zlib" && r.Verdict != store.VerdictMinor {
			t.Errorf("low severity: %+v", r)
		}
	}
	for name, in := range map[string]string{"wrong cve": strings.Replace(doc, "CVE-2026-1111", "CVE-2026-9999", 1), "malformed": `{"name":`, "trailing": doc + doc} {
		if _, err := ParseRedHat(strings.NewReader(in), "CVE-2026-1111"); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParseRedHat(strings.NewReader(doc), "../x"); err == nil {
		t.Error("invalid cve accepted")
	}
}

func TestParseUbuntu(t *testing.T) {
	doc := `{"id":"CVE-2026-2222","priority":"low","packages":[
	 {"name":"openssl","statuses":[
	   {"release_codename":"jammy","status":"needed","description":""},
	   {"release_codename":"focal","status":"ignored","description":"end of standard support"},
	   {"release_codename":"noble","status":"deferred","description":"revisit <i>later</i>"},
	   {"release_codename":"bionic","status":"not-affected","description":""},
	   {"release_codename":"esm-infra/xenial","status":"released","description":"1.0+esm3"},
	   {"release_codename":"xenial","status":"needed","description":""}]},
	 {"name":"curl","statuses":[
	   {"release_codename":"jammy","status":"released","description":"7.81-1ubuntu1.3"},
	   {"release_codename":"focal","status":"released","description":"7.68.0-1ubuntu2.20+esm1"},
	   {"release_codename":"trusty","status":"DNE","description":""}]},
	 {"name":"bad name!","statuses":[{"release_codename":"jammy","status":"needed"}]}]}`
	rows, err := ParseUbuntu(strings.NewReader(doc), "CVE-2026-2222")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.VendorVerdict{}
	for _, r := range rows {
		got[r.Release+"/"+r.Pkg] = r
		if r.URL != "https://ubuntu.com/security/CVE-2026-2222" || r.Source != "ubuntu" {
			t.Errorf("row %+v", r)
		}
	}
	check := func(k, verdict string) store.VendorVerdict {
		r, ok := got[k]
		if !ok || r.Verdict != verdict {
			t.Errorf("%s = %+v, want %s (all %v)", k, r, verdict, got)
		}
		return r
	}
	check("jammy/openssl", store.VerdictMinor) // needed + priority low
	check("focal/openssl", store.VerdictWontFix)
	check("noble/openssl", store.VerdictDeferred)
	check("bionic/openssl", store.VerdictNotAffected)
	if r := check("xenial/openssl", store.VerdictMinor); !strings.Contains(r.Note, "Ubuntu Pro/ESM") {
		t.Errorf("esm note missing: %+v", r)
	}
	if r := check("focal/curl", store.VerdictMinor); !strings.Contains(r.Note, "Ubuntu Pro/ESM") {
		t.Errorf("released+esm note missing: %+v", r)
	}
	if r, ok := got["trusty/curl"]; ok {
		t.Errorf("DNE must not get a verdict: %+v", r)
	}
	if _, ok := got["jammy/curl"]; ok {
		t.Error("a plain released fix must not get a verdict")
	}
	if len(got) != 6 {
		t.Errorf("got %d rows: %v", len(got), got)
	}
	hi := strings.Replace(doc, `"low"`, `"high"`, 1)
	rows, _ = ParseUbuntu(strings.NewReader(hi), "CVE-2026-2222")
	for _, r := range rows {
		if r.Release == "jammy" && r.Pkg == "openssl" && r.Verdict != store.VerdictAffected {
			t.Errorf("high needed: %+v", r)
		}
	}
	for name, in := range map[string]string{"wrong cve": strings.Replace(doc, "CVE-2026-2222", "CVE-2026-9", 1), "malformed": `{"id":`, "trailing": doc + doc} {
		if _, err := ParseUbuntu(strings.NewReader(in), "CVE-2026-2222"); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestVerdictsOfMatchesHostOSAndRelease(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("deb12", "debian", "12"), hostSnap("deb11", "debian", "11"),
		hostSnap("ubu22", "ubuntu", "22.04"), hostSnap("rocky9", "rocky", "9.4"), hostSnap("plain", "", "")}); err != nil {
		t.Fatal(err)
	}
	rows := []store.VendorVerdict{
		{Source: "debian", Release: "bookworm", Pkg: "openssl", CVE: "CVE-2026-0001", Verdict: "minor", Note: "n"},
		{Source: "ubuntu", Release: "jammy", Pkg: "openssl", CVE: "CVE-2026-0001", Verdict: "deferred"},
		{Source: "redhat", Release: "9", Pkg: "openssl", CVE: "CVE-2026-0001", Verdict: "will_not_fix"},
	}
	if err := st.ReplaceVendorSource(ctx, "debian", rows[:1], "x"); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows[1:] {
		if err := st.SaveVendorCVE(ctx, r.Source, r.CVE, []store.VendorVerdict{r}); err != nil {
			t.Fatal(err)
		}
	}
	var fs []store.Finding
	for _, h := range []string{"deb12", "deb11", "ubu22", "rocky9", "plain"} {
		fs = append(fs, store.Finding{Host: h, Pkg: "openssl3", SourceName: "openssl", VulnID: "CVE-2026-0001"})
	}
	// no source name: matched by the package name
	fs = append(fs, store.Finding{Host: "deb12", Pkg: "openssl", VulnID: "CVE-2026-0001"})
	vs, err := st.VerdictsOf(ctx, fs)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"deb12": "minor", "ubu22": "deferred", "rocky9": "will_not_fix", "deb11": "", "plain": ""} {
		got := vs[store.VerdictKey{Host: host, VulnID: "CVE-2026-0001", Pkg: "openssl"}].Verdict
		if got != want {
			t.Errorf("%s: %q want %q", host, got, want)
		}
	}
	if len(vs) != 3 {
		t.Errorf("verdicts %v", vs)
	}
	if _, ok := vs[store.VerdictKey{Host: "deb12", VulnID: "CVE-2026-0001", Pkg: "openssl"}]; !ok {
		t.Error("by package name: missing")
	}
	// verdicts never change the findings the store counts
	if e, err := st.VerdictsOf(ctx, nil); err != nil || len(e) != 0 {
		t.Errorf("empty input: %v %v", e, err)
	}
}

// -- refresher ---------------------------------------------------------

func gzipped(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestRefresherOffByDefault(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("d", "debian", "12"), hostSnap("u", "ubuntu", "22.04")}); err != nil {
		t.Fatal(err)
	}
	r := &Refresher{Store: st, Refresh: time.Hour, Log: discard(), AllowHTTP: true}
	r.Once(ctx)
	if hits.Load() != 0 {
		t.Errorf("a refresher without URLs made %d requests", hits.Load())
	}
	if s, _ := st.VendorStates(ctx); len(s) != 0 {
		t.Errorf("state written while off: %v", s)
	}
}

func TestDebianRefreshKeepsLastGoodDataAndPrunesWhenOff(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("d", "debian", "12")}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	body, code := gzipped(debianFixture), 200
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if code != 200 {
			http.Error(w, "boom <b>", code)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	r := &Refresher{Store: st, DebianURL: srv.URL + "/json", Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(), Now: func() time.Time { return now }}
	st.SetClock(func() time.Time { return now })
	r.Once(ctx)
	states, _ := st.VendorStates(ctx)
	if s := states["debian"]; s.Rows != 6 || s.Error != "" || s.LastOK == "" || s.DataDate != "bookworm" {
		t.Fatalf("state %+v", s)
	}
	n := hits.Load()
	now = now.Add(time.Hour)
	r.Once(ctx)
	if hits.Load() != n {
		t.Error("refreshed before due")
	}
	// failure after the interval keeps the data
	mu.Lock()
	code = 500
	mu.Unlock()
	now = now.Add(25 * time.Hour)
	r.Once(ctx)
	states, _ = st.VendorStates(ctx)
	if s := states["debian"]; s.Error == "" || s.Rows != 6 || strings.ContainsAny(s.Error, "<>") {
		t.Errorf("failure state %+v", s)
	}
	vs, _ := st.VerdictsOf(ctx, []store.Finding{{Host: "d", Pkg: "curl", VulnID: "CVE-2026-0003"}})
	if len(vs) != 1 {
		t.Errorf("last good data lost: %v", vs)
	}
	// a malformed body also keeps it
	mu.Lock()
	code, body = 200, []byte(`{"openssl":{"CVE-2026-0001":`)
	mu.Unlock()
	now = now.Add(2 * time.Hour)
	r.Once(ctx)
	vs, _ = st.VerdictsOf(ctx, []store.Finding{{Host: "d", Pkg: "curl", VulnID: "CVE-2026-0003"}})
	if len(vs) != 1 {
		t.Errorf("malformed body replaced the data: %v", vs)
	}
	// switched off at start: the data goes
	off := &Refresher{Store: st, Refresh: time.Hour, Log: discard()}
	off.PruneOff(ctx)
	if s, _ := st.VendorStates(ctx); len(s) != 0 {
		t.Errorf("state kept after off: %v", s)
	}
	if vs, _ := st.VerdictsOf(ctx, []store.Finding{{Host: "d", Pkg: "curl", VulnID: "CVE-2026-0003"}}); len(vs) != 0 {
		t.Errorf("data kept after off: %v", vs)
	}
}

func TestDebianNoDownloadWithoutDebianHosts(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	r := &Refresher{Store: st, DebianURL: srv.URL, Refresh: time.Hour, AllowHTTP: true, Log: discard()}
	r.Once(ctx)
	if hits.Load() != 0 {
		t.Error("downloaded without a Debian host or configured release")
	}
	r.DebianReleases = []string{"bookworm"}
	r.Once(ctx) // configured release: now it asks (and fails to parse the empty body)
	if hits.Load() != 1 {
		t.Errorf("hits %d", hits.Load())
	}
}

func TestDebianOversizeBodyRejected(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	// 3 MiB of zeros gzip to a few KiB; the decompressed cap is tested through openFeed in exploit,
	// here a body that is not JSON must be rejected whatever its size
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20))
	}))
	defer srv.Close()
	r := &Refresher{Store: st, DebianURL: srv.URL, DebianReleases: []string{"bookworm"}, Refresh: time.Hour, AllowHTTP: true, Log: discard()}
	r.Once(ctx)
	if s, _ := st.VendorStates(ctx); s["debian"].Error == "" || s["debian"].LastOK != "" {
		t.Errorf("%+v", s["debian"])
	}
	// https only without AllowHTTP
	r2 := &Refresher{Store: newStore(t), DebianURL: srv.URL, DebianReleases: []string{"bookworm"}, Refresh: time.Hour, Log: discard()}
	r2.Once(ctx)
	if s, _ := r2.Store.VendorStates(ctx); !strings.Contains(s["debian"].Error, "not https") {
		t.Errorf("http accepted: %+v", s["debian"])
	}
}

func TestPerCVEQueriesOnlyFamilyFindingsAndRateLimits(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	hosts := []store.HostSnapshot{hostSnap("rhel", "rhel", "9.4"), hostSnap("deb", "debian", "12"), hostSnap("ubu", "ubuntu", "22.04")}
	if err := st.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	save := func(host string, ids ...string) {
		var fs []store.Finding
		for _, id := range ids {
			fs = append(fs, store.Finding{Pkg: "openssl", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected"})
		}
		if err := st.SaveScan(ctx, host, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	save("rhel", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	save("deb", "CVE-2026-0100")
	save("ubu", "CVE-2026-0200", "CVE-2026-0001")
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		cve := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/rh/") && cve == "CVE-2026-0003":
			notFound(w, redHatNotFound)
		case strings.HasPrefix(r.URL.Path, "/rh/"):
			fmt.Fprintf(w, `{"name":%q,"threat_severity":"Moderate","package_state":[{"product_name":"Red Hat Enterprise Linux 9","fix_state":"Will not fix","package_name":"openssl","cpe":"cpe:/o:redhat:enterprise_linux:9"}]}`, cve)
		default:
			fmt.Fprintf(w, `{"id":%q,"priority":"medium","packages":[{"name":"openssl","statuses":[{"release_codename":"jammy","status":"ignored","description":"eol"}]}]}`, cve)
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	var sleeps []time.Duration
	r := &Refresher{Store: st, RedHatURL: srv.URL + "/rh/", UbuntuURL: srv.URL + "/ub/", PerMinute: 2, UbuntuPerMinute: 5, Refresh: 24 * time.Hour, AllowHTTP: true,
		Log: discard(), Now: func() time.Time { return now }, Sleep: func(_ context.Context, d time.Duration) { sleeps = append(sleeps, d) }}
	st.SetClock(func() time.Time { return now })
	r.Once(ctx)
	// round 1: Red Hat limited to 2 of its 3 CVEs; Ubuntu asks its own two
	for p, n := range asked {
		if n != 1 || p == "/rh/CVE-2026-0100.json" || p == "/ub/CVE-2026-0100.json" || p == "/ub/CVE-2026-0003.json" || p == "/rh/CVE-2026-0200.json" {
			t.Errorf("unexpected query %s x%d", p, n)
		}
	}
	rh := 0
	for p := range asked {
		if strings.HasPrefix(p, "/rh/") {
			rh++
		}
	}
	if rh != 2 || len(asked) != 4 {
		t.Fatalf("round 1 asked %v", asked)
	}
	if len(sleeps) == 0 || sleeps[0] != 30*time.Second {
		t.Errorf("rate gap: %v", sleeps)
	}
	// round 2 (a minute later): the remaining RH CVE (404 = cached "nothing"), others not due
	now = now.Add(time.Minute)
	r.Once(ctx)
	if asked["/rh/CVE-2026-0003.json"] != 1 || len(asked) != 5 {
		t.Fatalf("round 2 asked %v", asked)
	}
	// round 3: everything cached
	now = now.Add(time.Minute)
	r.Once(ctx)
	if len(asked) != 5 {
		t.Errorf("round 3 re-asked: %v", asked)
	}
	for _, n := range asked {
		if n != 1 {
			t.Errorf("asked twice: %v", asked)
		}
	}
	vs, _ := st.VerdictsOf(ctx, []store.Finding{{Host: "rhel", Pkg: "openssl", VulnID: "CVE-2026-0001"}, {Host: "ubu", Pkg: "openssl", VulnID: "CVE-2026-0200"}})
	if vs[store.VerdictKey{Host: "rhel", VulnID: "CVE-2026-0001", Pkg: "openssl"}].Verdict != "will_not_fix" ||
		vs[store.VerdictKey{Host: "ubu", VulnID: "CVE-2026-0200", Pkg: "openssl"}].Verdict != "will_not_fix" {
		t.Errorf("verdicts %v", vs)
	}
	// after the refresh interval each CVE is asked again; a finding that went away is pruned
	save("rhel", "CVE-2026-0001")
	now = now.Add(25 * time.Hour)
	r.Once(ctx)
	if asked["/rh/CVE-2026-0001.json"] != 2 {
		t.Errorf("not refreshed after the interval: %v", asked)
	}
	if st2, _ := st.VendorCVEStates(ctx, "redhat"); len(st2) != 1 {
		t.Errorf("pruned CVEs remain: %v", st2)
	}
}

func TestPerCVEFailureKeepsDataAndStopsRound(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("rhel", "rhel", "9")}); err != nil {
		t.Fatal(err)
	}
	_ = st.SaveScan(ctx, "rhel", "h", "db", []store.Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-2026-0001", Severity: "HIGH", Status: "affected"}, {Pkg: "p", Installed: "1", VulnID: "CVE-2026-0002", Severity: "HIGH", Status: "affected"}})
	var code atomic.Int32
	code.Store(200)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if code.Load() != 200 {
			http.Error(w, "slow down", int(code.Load()))
			return
		}
		cve := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		fmt.Fprintf(w, `{"name":%q,"package_state":[{"fix_state":"Will not fix","package_name":"p","cpe":"cpe:/o:redhat:enterprise_linux:9"}]}`, cve)
	}))
	defer srv.Close()
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	r := &Refresher{Store: st, RedHatURL: srv.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(), Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) {}}
	r.Once(ctx)
	code.Store(429)
	now = now.Add(25 * time.Hour)
	hits.Store(0)
	r.Once(ctx)
	if hits.Load() != 1 {
		t.Errorf("a 429 must stop the round, got %d requests", hits.Load())
	}
	vs, _ := st.VerdictsOf(ctx, []store.Finding{{Host: "rhel", Pkg: "p", VulnID: "CVE-2026-0001"}})
	if len(vs) != 1 {
		t.Errorf("data lost on failure: %v", vs)
	}
	if s, _ := st.VendorCVEStates(ctx, "redhat"); s["CVE-2026-0001"].Error == "" || s["CVE-2026-0001"].LastOK == "" {
		t.Errorf("state %+v", s)
	}
}

// slowUbuntu serves 404 for every CVE, except: CVE-2026-0001 never answers, CVE-2026-0002 sends the headers and
// the start of the document and then stalls.
func slowUbuntu(t *testing.T, asked *[]string, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cve := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		mu.Lock()
		*asked = append(*asked, cve)
		mu.Unlock()
		switch cve {
		case "CVE-2026-0002":
			fmt.Fprint(w, "{")
			w.(http.Flusher).Flush()
			fallthrough
		case "CVE-2026-0001":
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		default:
			notFound(w, ubuntuNotFound(cve))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func ubuntuFindings(t *testing.T, st *store.Store, n int) {
	t.Helper()
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{hostSnap("u1", "ubuntu", "24.04")}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for i := 1; i <= n; i++ {
		fs = append(fs, store.Finding{Pkg: "p", Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "HIGH", Status: "affected"})
	}
	if err := st.SaveScan(context.Background(), "u1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
}

func TestPerCVESlowAnswerIsSkippedAndGoesLast(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	ubuntuFindings(t, st, 5)
	var mu sync.Mutex
	var asked []string
	srv := slowUbuntu(t, &asked, &mu)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	r := &Refresher{Store: st, UbuntuURL: srv.URL, UbuntuPerMinute: 3, Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(),
		QueryIdle: 200 * time.Millisecond, MaxQuery: 2 * time.Second,
		Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) {}}

	r.Once(ctx)
	mu.Lock()
	first := strings.Join(asked, " ")
	mu.Unlock()
	if got, want := first, "CVE-2026-0001 CVE-2026-0002 CVE-2026-0003"; got != want {
		t.Fatalf("first round asked %q, want %q", got, want)
	}
	if _, waits := r.waiting(store.VendorUbuntu); waits {
		t.Error("slow answers must not start a backoff")
	}
	states, err := st.VendorCVEStates(ctx, store.VendorUbuntu)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if !strings.HasPrefix(states[c].Error, store.SlowAnswerPrefix) {
			t.Errorf("%s: error = %q, want a slow answer", c, states[c].Error)
		}
	}
	if states["CVE-2026-0003"].LastOK == "" {
		t.Error("the CVE after the slow ones was not stored")
	}

	// The failed ones are due again, but the never asked ones come first.
	now = now.Add(2 * time.Hour)
	mu.Lock()
	asked = nil
	mu.Unlock()
	r.Once(ctx)
	mu.Lock()
	got := strings.Join(asked, " ")
	mu.Unlock()
	if want := "CVE-2026-0004 CVE-2026-0005 CVE-2026-0001"; got != want {
		t.Errorf("second round asked %q, want %q", got, want)
	}
}

func TestPerCVENoConnectionStopsRound(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	ubuntuFindings(t, st, 3)
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close() // connection refused
	r := &Refresher{Store: st, UbuntuURL: srv.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(), Sleep: func(context.Context, time.Duration) {}}
	r.Once(ctx)
	states, err := st.VendorCVEStates(ctx, store.VendorUbuntu)
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 || strings.HasPrefix(states["CVE-2026-0001"].Error, store.SlowAnswerPrefix) {
		t.Errorf("states = %+v, want one failure that is no slow answer", states)
	}
	if _, waits := r.waiting(store.VendorUbuntu); !waits {
		t.Error("an unreachable service must start a backoff")
	}
}

// -- performance ---------------------------------------------------------

func bigDebianJSON(n int) []byte {
	var b bytes.Buffer
	b.WriteString("{")
	for i := 0; i < n/3; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"pkg%d":{`, i)
		for j := 0; j < 3; j++ {
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"CVE-2026-%d":{"description":"%s","releases":{"bookworm":{"status":"open","urgency":"low","nodsa":"Minor issue","nodsa_reason":"no-dsa"},"bullseye":{"status":"resolved","fixed_version":"1.2"}}}`,
				i*3+j+1000, strings.Repeat("long description ", 20))
		}
		b.WriteString("}")
	}
	b.WriteString("}")
	return b.Bytes()
}

func TestDebianParseAndWritePerformance(t *testing.T) {
	const n = 30000
	data := bigDebianJSON(n)
	st := newStore(t)
	t0 := time.Now()
	res, err := ParseDebian(bytes.NewReader(data), map[string]bool{"bookworm": true})
	parse := time.Since(t0)
	if err != nil || len(res.Rows) != n {
		t.Fatal(err, len(res.Rows))
	}
	t0 = time.Now()
	if err := st.ReplaceVendorSource(context.Background(), "debian", res.Rows, "bookworm"); err != nil {
		t.Fatal(err)
	}
	write := time.Since(t0)
	t.Logf("%d verdicts from %d MiB: parse %v, write %v", n, len(data)>>20, parse, write)
	if write > time.Second && !raceEnabled {
		t.Errorf("write took %v, want < 1s", write)
	}
	// a second replace (the daily refresh) is as fast
	t0 = time.Now()
	if err := st.ReplaceVendorSource(context.Background(), "debian", res.Rows, "bookworm"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > time.Second && !raceEnabled {
		t.Errorf("second write took %v", d)
	} else {
		t.Logf("second write %v", d)
	}
}

// A service that is down must not be asked again every round: the rounds back off (5 min, 10 min, ... up to
// an hour), whatever CVE is next. Before, every round asked the next CVE and waited for its timeout.
func TestPerCVEDownServiceBacksOffRounds(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("u1", "ubuntu", "24.04")}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for i := 1; i <= 30; i++ {
		fs = append(fs, store.Finding{Pkg: "p", Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "HIGH", Status: "affected"})
	}
	_ = st.SaveScan(ctx, "u1", "h", "db", fs)
	var hits atomic.Int32
	var code atomic.Int32
	code.Store(503)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if code.Load() != 200 {
			http.Error(w, "down", int(code.Load()))
			return
		}
		notFound(w, ubuntuNotFound(strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")))
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	r := &Refresher{Store: st, UbuntuURL: srv.URL, Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(), Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) {}}
	// Two hours of one round per minute: requests at 0, 5, 15, 35 and 75 minutes (waits 5, 10, 20, 40 min), not 120.
	for i := 0; i < 120; i++ {
		r.Once(ctx)
		now = now.Add(time.Minute)
	}
	if h := hits.Load(); h != 5 {
		t.Errorf("a down service got %d requests in two hours, want 5 (backoff 5, 10, 20, 40 min)", h)
	}
	// The service comes back: the next round after the wait works and the backoff is gone.
	code.Store(200)
	now = now.Add(2 * time.Hour)
	hits.Store(0)
	r.Once(ctx)
	if hits.Load() == 0 {
		t.Fatal("no request after the wait")
	}
	if _, waiting := r.waiting(store.VendorUbuntu); waiting {
		t.Error("backoff stays after a good round")
	}
}

// The idle timeout counts the time without data, not the whole download: a slow body that keeps
// coming finishes, a stalled one fails.
func TestGetIdleTimeoutNotTotal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for i := 0; i < 6; i++ {
			fmt.Fprint(w, "x")
			fl.Flush()
			if r.URL.Query().Get("stall") != "" && i == 1 {
				<-r.Context().Done()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer srv.Close()
	r := &Refresher{AllowHTTP: true, Log: discard()}
	resp, err := r.get(context.Background(), srv.URL, 300*time.Millisecond, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body) // 600 ms in total, more than the idle time
	resp.Body.Close()
	if err != nil || len(b) != 6 {
		t.Fatalf("slow body: %d bytes, err %v", len(b), err)
	}
	resp, err = r.get(context.Background(), srv.URL+"?stall=1", 300*time.Millisecond, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil || !strings.Contains(err.Error(), "no data for") {
		t.Errorf("stalled body: err = %v", err)
	}
}

// The 404 bodies of the real services (December 2026).
const redHatNotFound = `"{\"message\":\"Not Found\"}"`

func ubuntuNotFound(cve string) string {
	return `{"message":"CVE with id '` + cve + `' does not exist"}`
}

func notFound(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, body)
}

// A module package is listed once per stream and the host's stream is not known: the most urgent state wins and
// no stream's "not affected" is claimed.
func TestParseRedHatModuleStreams(t *testing.T) {
	st := func(pkg, state string) string {
		return fmt.Sprintf(`{"fix_state":%q,"package_name":%q,"cpe":"cpe:/o:redhat:enterprise_linux:8"}`, state, pkg)
	}
	doc := `{"name":"CVE-2026-3333","package_state":[` + strings.Join([]string{
		st("nodejs:18/nodejs", "Not affected"), st("nodejs:20/nodejs", "Affected"),
		st("php:8.0/php", "Will not fix"), st("php:8.2/php", "Not affected"),
		st("ruby:3.1/ruby", "Not affected"),
		st("perl", "Not affected"), st("perl:5.32/perl", "Under investigation"),
		st("sudo", "Not affected"), st("sudo", "Not affected"),
	}, ",") + `]}`
	rows, err := ParseRedHat(strings.NewReader(doc), "CVE-2026-3333")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Pkg] = r.Verdict + "|" + r.RawState
	}
	want := map[string]string{"nodejs": "affected|Affected (module nodejs:20)", "php": "will_not_fix|Will not fix (module php:8.0)", "sudo": "not_affected|Not affected"}
	if !maps.Equal(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}

// Only the service's own "unknown CVE" answer removes stored verdicts; any other 404 and a JSON answer that is no
// CVE document keep the last good data.
func TestPerCVENotFoundKeepsData(t *testing.T) {
	const cve = "CVE-2026-0001"
	for _, src := range []struct{ name, os, ver, doc, unknown string }{
		{store.VendorRedHat, "rhel", "9", `{"name":"` + cve + `","package_state":[{"fix_state":"Will not fix","package_name":"p","cpe":"cpe:/o:redhat:enterprise_linux:9"}]}`, redHatNotFound},
		{store.VendorUbuntu, "ubuntu", "22.04", `{"id":"` + cve + `","packages":[{"name":"p","statuses":[{"release_codename":"jammy","status":"ignored"}]}]}`, ubuntuNotFound(cve)},
	} {
		t.Run(src.name, func(t *testing.T) {
			ctx := context.Background()
			st := newStore(t)
			if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostSnap("h", src.os, src.ver)}); err != nil {
				t.Fatal(err)
			}
			_ = st.SaveScan(ctx, "h", "h", "db", []store.Finding{{Pkg: "p", Installed: "1", VulnID: cve, Severity: "HIGH", Status: "affected"}})
			code, body := http.StatusOK, src.doc // set between rounds only
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			st.SetClock(func() time.Time { return now })
			r := &Refresher{Store: st, Refresh: 24 * time.Hour, AllowHTTP: true, Log: discard(), Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) {}}
			if src.name == store.VendorRedHat {
				r.RedHatURL = srv.URL
			} else {
				r.UbuntuURL = srv.URL
			}
			round := func(c int, b string) (int, store.CVEQueryState) {
				t.Helper()
				code, body = c, b
				now = now.Add(25 * time.Hour)
				r.Once(ctx)
				vs, err := st.VerdictsOf(ctx, []store.Finding{{Host: "h", Pkg: "p", VulnID: cve}})
				if err != nil {
					t.Fatal(err)
				}
				states, err := st.VendorCVEStates(ctx, src.name)
				if err != nil {
					t.Fatal(err)
				}
				return len(vs), states[cve]
			}
			if n, _ := round(http.StatusOK, src.doc); n != 1 {
				t.Fatalf("no verdict stored: %d", n)
			}
			for _, bad := range []struct {
				code int
				body string
			}{
				{404, ""}, {404, "<html>not found</html>"}, {404, `{"message":"Not Found"}`}, {404, `{"status":404,"error":"Not Found"}`},
				{200, `{}`}, {200, `{"message":"blocked"}`},
			} {
				if n, s := round(bad.code, bad.body); n != 1 || s.Error == "" {
					t.Errorf("HTTP %d %q: verdicts %d, error %q; want the data kept and a failure", bad.code, bad.body, n, s.Error)
				}
			}
			if n, s := round(http.StatusNotFound, src.unknown); n != 0 || s.Error != "" {
				t.Errorf("unknown CVE: verdicts %d, error %q", n, s.Error)
			}
		})
	}
}
