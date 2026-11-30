//go:build scalebench

package web

// /vulns read benchmark (docs/SCALE.md): both views, every sort in both
// directions at page 1, 50 and the last page, each filter alone and two
// combined, q=, cve=, host=, as a global admin and as a single-tenant viewer.
// Every request is timed on the real handler. A case above PW_SCALE_GATE_MS (default
// 200) at p95 fails the test after the table was printed.
//
//	PW_SCALE_DB    database built by pw-scalegen (required; <db>.meta.json beside it)
//	PW_SCALE_RUNS  timed requests per case and role (default 10)
//	PW_SCALE_OUT   file the markdown table is written to (default: log only)
//	PW_SCALE_ONLY  only the cases whose name contains this text

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/rollout"
	"patchsight/internal/scalegen"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func TestScaleVulns(t *testing.T) {
	dbPath := os.Getenv("PW_SCALE_DB")
	if dbPath == "" {
		t.Skip("PW_SCALE_DB not set")
	}
	runs := 10
	if v, err := strconv.Atoi(os.Getenv("PW_SCALE_RUNS")); err == nil && v > 0 {
		runs = v
	}
	gate := 200.0
	if v, err := strconv.ParseFloat(os.Getenv("PW_SCALE_GATE_MS"), 64); err == nil {
		gate = v
	}
	var meta scalegen.Meta
	b, err := os.ReadFile(dbPath + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetAnalysisOnly(true)
	rp, err := store.OpenReadPool(st, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Close() })
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates: map[string]semaphore.Template{
			"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}},
		}, HostExists: st.HostExists})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: rp, Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: false,
		Tenants: []TenantAccess{{ID: scalegen.Tenants[0], ViewerGroup: "tenant-a-viewer"}},
		VulnDB:  func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	roles := []struct {
		name  string
		hdr   http.Header
		scope store.Scope
	}{{"admin", hdr("a@x", "patchsight-admin"), store.AllScope}, {"tenant", hdr("t@x", "tenant-a-viewer"), store.TenantScope(scalegen.Tenants[0])}}
	get := func(path string, hd http.Header) (int, time.Duration) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "pw.test"
		for k, v := range hd {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		t0 := time.Now()
		h.ServeHTTP(w, r)
		return w.Code, time.Since(t0)
	}
	type filt struct {
		name, query string
		cf          store.CombinedFilter
	}
	cf := func(f store.CombinedFilter) store.CombinedFilter { f.Park = true; return f }
	filters := []filt{
		{"none", "", cf(store.CombinedFilter{})},
		{"severity=CRITICAL", "severity=CRITICAL", cf(store.CombinedFilter{FindingFilter: store.FindingFilter{Severity: "CRITICAL"}})},
		{"fix=none", "fix=none", cf(store.CombinedFilter{Fix: store.FixNone})},
		{"fix=available", "fix=available", cf(store.CombinedFilter{Fix: store.FixAvailable})},
		{"remote=1", "remote=1", cf(store.CombinedFilter{FindingFilter: store.FindingFilter{RemoteUnauth: true}})},
		{"priority=now", "priority=" + store.TierNow, cf(store.CombinedFilter{Priority: store.TierNow})},
		{"location=container", "location=" + store.LocContainer, cf(store.CombinedFilter{Location: store.LocContainer})},
		{"severity+fix", "severity=HIGH&fix=available", cf(store.CombinedFilter{FindingFilter: store.FindingFilter{Severity: "HIGH"}, Fix: store.FixAvailable})},
		{"remote+priority", "remote=1&priority=" + store.TierNow, cf(store.CombinedFilter{FindingFilter: store.FindingFilter{RemoteUnauth: true}, Priority: store.TierNow})},
		{"location+severity", "location=" + store.LocContainer + "&severity=MEDIUM", cf(store.CombinedFilter{Location: store.LocContainer, FindingFilter: store.FindingFilter{Severity: "MEDIUM"}})},
		{"q=<common pkg>", "q=" + meta.CommonPkg, cf(store.CombinedFilter{FindingFilter: store.FindingFilter{Query: meta.CommonPkg}})},
		{"cve=<common CVE>", "cve=" + meta.CommonCVE, cf(store.CombinedFilter{CVE: meta.CommonCVE})},
		{"host=<big host>", "host=" + meta.BigHost, cf(store.CombinedFilter{FindingFilter: store.FindingFilter{Host: meta.BigHost}})},
	}
	cveSorts := []string{"", "id", "priority", "severity", "hosts", "findings", "kev", "epss"}
	findSorts := []string{"", "id", "priority", "severity", "host", "package", "seen"}
	only := os.Getenv("PW_SCALE_ONLY")
	var out strings.Builder
	say := func(f string, a ...any) {
		s := fmt.Sprintf(f, a...)
		out.WriteString(s + "\n")
		t.Log(s)
	}
	say("| role | view | filter | sort | dir | page | p50 ms | p95 ms | max ms |")
	say("|---|---|---|---|---|---|---|---|---|")
	var slow []string
	run := func(role int, view string, ft filt, sort, dir string, page int, lastPage func(string, int) int) {
		pname := strconv.Itoa(page)
		if page == -1 {
			pname = "last"
		}
		name := fmt.Sprintf("%s %s %s %s %s p%s", roles[role].name, view, ft.name, orDefault(sort), orDefault(dir), pname)
		if only != "" && !strings.Contains(name, only) {
			return
		}
		page = lastPage(view, page)
		q := []string{}
		if ft.query != "" {
			q = append(q, ft.query)
		}
		if view == "findings" {
			q = append(q, "view=findings")
		}
		if sort != "" {
			q = append(q, "sort="+sort, "dir="+dir)
		}
		if page > 1 {
			q = append(q, "page="+strconv.Itoa(page))
		}
		path := "/vulns"
		if len(q) > 0 {
			path += "?" + strings.Join(q, "&")
		}
		get(path, roles[role].hdr) // warm up
		var ds []time.Duration
		for i := 0; i < runs; i++ {
			code, d := get(path, roles[role].hdr)
			if code != 200 {
				t.Fatalf("%s: status %d", path, code)
			}
			ds = append(ds, d)
		}
		say("| %s | %s | %s | %s | %s | %d | %s | %s | %s |", roles[role].name, view, ft.name, orDefault(sort), orDefault(dir), page, ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
		if p := float64(pct(ds, 0.95).Microseconds()) / 1000; p >= gate {
			slow = append(slow, fmt.Sprintf("%s: p95 %.1f ms (%s)", name, p, path))
		}
	}
	ctx := context.Background()
	for ri := range roles {
		for _, ft := range filters {
			ri, ft := ri, ft
			var gl store.CVEGroupList
			var l store.CombinedList
			loaded := false
			load := func() {
				if loaded {
					return
				}
				loaded = true
				var err error
				if gl, l, err = st.ListFindingsPage(ctx, roles[ri].scope, ft.cf, 0, 1); err != nil {
					t.Fatal(err)
				}
				t.Logf("%s %s: %d CVEs, %d findings", roles[ri].name, ft.name, gl.CVEs, l.Total)
			}
			lastPage := func(view string, pg int) int {
				if pg != -1 {
					return pg
				}
				load()
				if view == "cve" {
					return max(1, (gl.CVEs+99)/100)
				}
				return max(1, (l.Total+99)/100)
			}
			sortsAll := ft.name == "none"
			cs, fs := []string{""}, []string{""}
			if sortsAll {
				cs, fs = cveSorts, findSorts
			}
			for _, srt := range cs {
				for _, dir := range []string{"asc", "desc"} {
					if srt == "" && dir == "desc" {
						continue
					}
					for _, pg := range []int{1, 50, -1} {
						run(ri, "cve", ft, srt, dir, pg, lastPage)
					}
				}
			}
			for _, srt := range fs {
				for _, dir := range []string{"asc", "desc"} {
					if srt == "" && dir == "desc" {
						continue
					}
					for _, pg := range []int{1, 50, -1} {
						run(ri, "findings", ft, srt, dir, pg, lastPage)
					}
				}
			}
		}
	}
	if p := os.Getenv("PW_SCALE_OUT"); p != "" {
		_ = os.WriteFile(p, []byte(out.String()), 0o600)
	}
	if len(slow) > 0 {
		t.Errorf("%d cases at or above %.0f ms p95:\n%s", len(slow), gate, strings.Join(slow, "\n"))
	}
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}
