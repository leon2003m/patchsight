package assetfeed

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"patchsight/internal/secret"
	"patchsight/internal/store"
)

func nvdJSON(total int, cves ...string) string {
	return fmt.Sprintf(`{"resultsPerPage":2000,"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`, total, strings.Join(cves, ","))
}

// cve builds a fixture entry for acme:gate with one range.
func cve(id string, score float64, start, end string) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"lastModified":"2026-11-01T00:00:00.000",
"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":%v}}]},
"configurations":[{"nodes":[{"cpeMatch":[
 {"vulnerable":true,"criteria":"cpe:2.3:a:acme:gate:*:*:*:*:*:*:*:*","versionStartIncluding":%q,"versionEndExcluding":%q},
 {"vulnerable":true,"criteria":"cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*","versionEndExcluding":"1.0"},
 {"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*"}]}]}]}}`, id, score, start, end)
}

type nvdFake struct {
	mu      sync.Mutex
	queries []string
	keys    []string
	status  int
	body    string
}

func (f *nvdFake) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.queries = append(f.queries, r.URL.RawQuery)
		f.keys = append(f.keys, r.Header.Get("apiKey"))
		if f.status != 0 && f.status != 200 {
			http.Error(w, "boom", f.status)
			return
		}
		_, _ = io.WriteString(w, f.body)
	}
}

type env struct {
	st    *store.Store
	now   time.Time
	clock *time.Time
	r     *Runner
	fake  *nvdFake
}

func newEnv(t *testing.T, assets ...store.AssetRow) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SyncAssets(context.Background(), assets); err != nil {
		t.Fatal(err)
	}
	fake := &nvdFake{body: nvdJSON(0)}
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	now := time.Now().UTC()
	e := &env{st: st, fake: fake, now: now, clock: &now}
	e.r = &Runner{Store: st, NVDURL: srv.URL + "/rest/json/cves/2.0", Refresh: 24 * time.Hour, AllowHTTP: true,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return *e.clock },
		Sleep: func(context.Context, time.Duration) error { return nil }}
	return e
}

func gate(id, version string) store.AssetRow {
	src := "none"
	if version != "" {
		src = "config"
	}
	return store.AssetRow{ID: id, TenantID: "default", Kind: "manual", Name: id, CPEPart: "a", CPEVendor: "acme", CPEProduct: "gate",
		Version: version, VersionSource: src, Owner: "o", ReviewDays: 90}
}

func findings(t *testing.T, e *env) map[string]store.AssetFinding {
	t.Helper()
	fs, err := e.st.ListAssetFindingsScoped(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.AssetFinding{}
	for _, f := range fs {
		out[f.AssetID+"/"+f.VulnID+"/"+f.Source] = f
	}
	return out
}

func TestRunnerFetchesAndMatches(t *testing.T) {
	e := newEnv(t, gate("v-in", "2.5"), gate("v-out", "9.0"), gate("v-unknown", ""))
	e.fake.body = nvdJSON(2, cve("CVE-2026-1111", 7.5, "2.0", "3.0"), cve("CVE-2026-2222", 9.8, "5.0", "6.0"))
	e.r.APIKey = secret.New("k3y")
	e.r.Once(context.Background())

	// one NVD query for the three assets (same CPE), with the key header
	if len(e.fake.queries) != 1 {
		t.Fatalf("%d NVD queries: %v", len(e.fake.queries), e.fake.queries)
	}
	if !strings.Contains(e.fake.queries[0], "virtualMatchString=cpe%3A2.3%3Aa%3Aacme%3Agate%3A") || strings.Contains(e.fake.queries[0], "lastMod") {
		t.Errorf("query: %s", e.fake.queries[0])
	}
	if e.fake.keys[0] != "k3y" {
		t.Errorf("api key header %q", e.fake.keys[0])
	}
	fs := findings(t, e)
	want := map[string]string{
		"v-in/CVE-2026-1111/nvd":      store.AssetAffected,
		"v-unknown/CVE-2026-1111/nvd": store.AssetInfo, // high, versionless
		"v-unknown/CVE-2026-2222/nvd": store.AssetAssess,
		"v-out/CVE-2026-1111/nvd":     "", // not listed
	}
	for k, st := range want {
		got, ok := fs[k]
		if (st == "") == ok || got.State != st {
			t.Errorf("%s: %+v (listed %v), want %q", k, got, ok, st)
		}
	}
	if len(fs) != 3 {
		t.Errorf("%d findings: %v", len(fs), fs)
	}
	states, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
	if s := states["nvd:a:acme:gate"]; s.LastOK == "" || s.Error != "" {
		t.Errorf("feed state %+v", s)
	}
}

func TestRunnerIncrementalAndRefreshGate(t *testing.T) {
	e := newEnv(t, gate("g", "2.5"))
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 7.5, "2.0", "3.0"))
	e.r.Once(context.Background())
	// not due yet: no second request
	*e.clock = e.clock.Add(time.Hour)
	e.r.Once(context.Background())
	if len(e.fake.queries) != 1 {
		t.Fatalf("not due, but %d queries", len(e.fake.queries))
	}
	// due: incremental, with lastMod window; the changed entry replaces the old one
	*e.clock = e.clock.Add(24 * time.Hour)
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 7.5, "2.0", "2.2")) // fixed in 2.2
	e.r.Once(context.Background())
	if len(e.fake.queries) != 2 || !strings.Contains(e.fake.queries[1], "lastModStartDate=") || !strings.Contains(e.fake.queries[1], "lastModEndDate=") {
		t.Fatalf("queries: %v", e.fake.queries)
	}
	if len(findings(t, e)) != 0 {
		t.Errorf("a CVE that is now out of range is still listed: %v", findings(t, e))
	}
	// an unchanged CVE that the incremental fetch did not return stays cached
	rows, _ := e.st.ListNVD(context.Background(), "a:acme:gate")
	if len(rows) != 1 {
		t.Errorf("cache has %d rows", len(rows))
	}
	// older than the incremental window: full fetch again
	*e.clock = e.clock.Add(200 * 24 * time.Hour)
	e.r.Once(context.Background())
	if q := e.fake.queries[len(e.fake.queries)-1]; strings.Contains(q, "lastMod") {
		t.Errorf("expected a full fetch: %s", q)
	}
}

func TestRunnerPagination(t *testing.T) {
	e := newEnv(t, gate("g", ""))
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = io.WriteString(w, nvdJSON(2, cve("CVE-2026-0001", 9.5, "1", "2")))
			return
		}
		_, _ = io.WriteString(w, strings.Replace(nvdJSON(2, cve("CVE-2026-0002", 9.5, "1", "2")), `"startIndex":0`, `"startIndex":1`, 1))
	}))
	defer srv.Close()
	e.r.NVDURL = srv.URL
	e.r.Once(context.Background())
	if calls != 2 || len(findings(t, e)) != 2 {
		t.Fatalf("calls %d findings %v", calls, findings(t, e))
	}
}

func TestRunnerFeedErrorKeepsOldRows(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"http 500":        {500, ""},
		"missing fields":  {200, "{}"},
		"missing list":    {200, `{"resultsPerPage":0,"startIndex":0,"totalResults":0}`},
		"unfinished page": {200, nvdJSON(1)},
		"repeated page":   {200, nvdJSON(2, cve("CVE-2026-1111", 9.8, "2", "3"))},
		"trailing JSON":   {200, nvdJSON(0) + "{}"},
		"bad json":        {200, `{"vulnerabilities": [`},
		"bad cve id":      {200, nvdJSON(1, cve("not-a-cve", 9, "1", "2"))},
		"oversize body":   {200, nvdJSON(1, cve("CVE-2026-0009", 9, "1", "2")) + strings.Repeat(" ", maxPageBytes+10)},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, gate("g", ""))
			e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
			e.r.Once(context.Background())
			before := findings(t, e)
			if len(before) != 1 {
				t.Fatalf("setup: %v", before)
			}
			prev, err := e.st.AssetFeedStates(context.Background(), store.AllScope)
			if err != nil {
				t.Fatal(err)
			}
			*e.clock = e.clock.Add(maxIncremental + time.Hour) // full fetch would erase the cache
			e.fake.status, e.fake.body = tc.status, tc.body
			e.r.Once(context.Background())
			after := findings(t, e)
			if len(after) != 1 || after["g/CVE-2026-1111/nvd"].State != store.AssetAssess {
				t.Errorf("rows changed after a failed feed: %v", after)
			}
			states, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
			s := states["nvd:a:acme:gate"]
			if s.Error == "" || s.LastOK == "" || s.LastOK != prev["nvd:a:acme:gate"].LastOK {
				t.Errorf("state after failure %+v (want an error and the old last_ok)", s)
			}
			if strings.Contains(s.Error, "http://") {
				t.Errorf("the URL leaks into the error: %s", s.Error)
			}
		})
	}
}

func TestRunnerRetriesAfterFailureWithinAnHour(t *testing.T) {
	e := newEnv(t, gate("g", ""))
	e.fake.status = 500
	e.r.Once(context.Background())
	*e.clock = e.clock.Add(30 * time.Minute)
	e.r.Once(context.Background())
	if len(e.fake.queries) != 1 {
		t.Fatalf("retried too early: %d", len(e.fake.queries))
	}
	*e.clock = e.clock.Add(31 * time.Minute)
	e.r.Once(context.Background())
	if len(e.fake.queries) != 2 {
		t.Fatalf("no retry after an hour: %d", len(e.fake.queries))
	}
}

func TestRunnerSaaSAndOff(t *testing.T) {
	saas := gate("s", "")
	saas.Kind = "saas"
	e := newEnv(t, saas)
	e.r.Once(context.Background())
	if len(e.fake.queries) != 0 {
		t.Error("a SaaS asset caused an NVD query")
	}
	// NVD off: no request at all, findings still computed (from KEV)
	e2 := newEnv(t, gate("g", ""))
	e2.r.NVDURL = ""
	e2.r.Once(context.Background())
	if len(e2.fake.queries) != 0 {
		t.Error("NVD off but a query was made")
	}
}

func TestNVDRefusesPlainHTTPWithoutAllow(t *testing.T) {
	e := newEnv(t, gate("g", ""))
	e.r.AllowHTTP = false
	e.r.Once(context.Background())
	if len(e.fake.queries) != 0 {
		t.Error("http URL used without allow_http")
	}
	states, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
	if states["nvd:a:acme:gate"].Error == "" {
		t.Error("no error recorded")
	}
}
