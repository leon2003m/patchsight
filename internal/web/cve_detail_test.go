package web

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// The CVE page lists every finding of the id with its hosts, the viewer of one
// tenant sees only that tenant's hosts, and an id none of the visible hosts has
// is a 404 (the same page as an unknown id: nothing is revealed).
func TestCVEDetailPageAndScope(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	b := do(e.env, "GET", "/cves/CVE-2026-2000", uGViewer, nil)
	if b.Code != 200 {
		t.Fatalf("global viewer: status %d %s", b.Code, b.Body.String())
	}
	body := b.Body.String()
	for _, want := range []string{"CVE-2026-2000", "other side", "Vulnerabilities</a>", "Affected here", `href="/hosts/bravo-web"`, `href="/hosts/orphan-x"`,
		`href="/hosts/bravo-web/assess?cve=CVE-2026-2000"`, `href="/vulns?q=CVE-2026-2000"`, "Show in the finding list",
		`>Status`, `>First seen`, "open, fix available", `href="https://nvd.nist.gov/vuln/detail/CVE-2026-2000"`, `aria-current="page"`} {
		if !strings.Contains(body, want) {
			t.Errorf("global viewer: page lacks %q", want)
		}
	}
	if strings.Contains(body, "/vulns?cve=") || strings.Contains(body, "view=findings") {
		t.Error("the CVE page links back into a filtered list of its own CVE")
	}

	// the shared CVE: tenant a sees its two hosts, not the other tenant's
	a := do(e.env, "GET", "/cves/CVE-2026-1000", uAViewer, nil)
	if a.Code != 200 {
		t.Fatalf("tenant a: status %d", a.Code)
	}
	ab := a.Body.String()
	for _, want := range []string{`href="/hosts/alpha-web"`, `href="/hosts/alpha-db"`} {
		if !strings.Contains(ab, want) {
			t.Errorf("tenant a lacks %q", want)
		}
	}
	for _, leak := range []string{"bravo", "orphan-x", "ambig-x"} {
		if strings.Contains(ab, leak) {
			t.Errorf("tenant a sees %q", leak)
		}
	}
	// a CVE only the other side has, an unknown id and a hostile id are the same 404
	for _, id := range []string{"CVE-2026-2000", "CVE-1999-0000", url.PathEscape("<script>")} {
		for _, tab := range []string{"", "/timeline"} {
			if w := do(e.env, "GET", "/cves/"+id+tab, uAViewer, nil); w.Code != 404 {
				t.Errorf("tenant a, %s%s: status %d, want 404", id, tab, w.Code)
			}
		}
	}
	if w := do(e.env, "GET", "/cves/CVE-2026-1000", uNobody, nil); w.Code == 200 {
		t.Error("a user without a role reaches the page")
	}
	// a container finding is a row too, with its image
	if w := do(e.env, "GET", "/cves/CVE-2026-3000", uGViewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "container ") {
		t.Errorf("image CVE: status %d, container row missing", w.Code)
	}
}

var (
	anchorRE = regexp.MustCompile(`<a\b[^>]*\bhref="([^"]*)"[^>]*>([^<]*)</a>`)
	cveIDRE  = regexp.MustCompile(`^(CVE-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3})$`)
)

// Every anchor whose text is a CVE id points to the page of that id, on every
// page that shows one. The history pages are covered too.
func TestEveryCVEIDLinksToItsPage(t *testing.T) {
	cfg := perffix.Small()
	cfg.Hosts = 8
	cfg.MinFind, cfg.MaxFind = 20, 60
	st, fl := perfStore(t, cfg)
	e := perfServer(t, st)
	admin := hdr("a@x", "patchsight-admin")
	cve := url.QueryEscape(fl.SampleCVE)
	paths := []string{
		"/vulns", "/vulns?view=findings", "/vulns?severity=CRITICAL", "/vulns?host=" + url.QueryEscape(fl.SampleHost) + "&view=findings",
		"/hosts/" + fl.SampleHost, "/hosts/" + fl.SampleHostWithImages, "/hosts/" + fl.SampleHost + "/history",
		"/hosts/" + fl.SampleHost + "/vulns", "/hosts/" + fl.SampleHostWithImages + "/vulns", "/hosts/" + fl.SampleHost + "/vulns?status=all", "/hosts/" + fl.SampleHost + "/facts", "/hosts/" + fl.SampleHost + "/software", "/hosts/" + fl.SampleHostWithImages + "/software", "/hosts/" + fl.SampleHostWithImages + "/containers",
		"/proposals/" + strconv.FormatInt(fl.SampleProposal, 10), "/containers", "/packages?q=lib", "/assets",
		"/vulns/assess?cve=" + cve, "/hosts/" + fl.SampleHost + "/assess?cve=" + cve, "/cves/" + cve,
		"/history", "/cves/" + cve, "/cves/" + cve + "/timeline", "/history/day", "/history/changes", "/package/history?name=libc6",
	}
	seen := 0
	linked := map[string]bool{}
	for _, p := range paths {
		w := do(e, "GET", p, admin, nil)
		if w.Code != 200 {
			t.Errorf("%s: status %d", p, w.Code)
			continue
		}
		for _, m := range anchorRE.FindAllStringSubmatch(w.Body.String(), -1) {
			text := strings.TrimSpace(m[2])
			if !cveIDRE.MatchString(text) {
				continue
			}
			seen++
			linked[m[1]] = true
			if m[1] != "/cves/"+text {
				t.Errorf("%s: the id %s links to %q, want /cves/%s", p, text, m[1], text)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no CVE id anchors found on any page: the test checks nothing")
	}
	// no dead ends: every linked page exists for the same viewer
	for p := range linked {
		if w := do(e, "GET", p, admin, nil); w.Code != 200 {
			t.Errorf("%s: status %d, a linked CVE id is a dead end", p, w.Code)
		}
	}
	t.Logf("%d CVE id anchors checked, %d distinct pages", seen, len(linked))
}

// A CVE without any open finding in scope but with a record in the history is a page
// with a state line, not a dead end; with no record in scope it stays a 404.
func TestCVEDetailFixedCVEFromHistory(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	e.srv.history = true // the History link and nav entry
	e.h = e.srv.Handler()
	ctx := context.Background()
	cveX := store.Finding{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-5000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "shared"}
	// bravo-1 gets the fix for the CVE only tenant b has
	if err := e.st.SaveScan(ctx, "bravo-1", "h", "db", []store.Finding{cveX}); err != nil {
		t.Fatal(err)
	}
	if b := e.get(t, histB, "/cves/CVE-2026-5001", 200); !strings.Contains(b, "No open finding. Last fixed on ") || !strings.Contains(b, `href="/cves/CVE-2026-5001/timeline"`) ||
		strings.Contains(b, "Affected here") || strings.Contains(b, "<tr>") {
		t.Errorf("tenant b: state line or history link missing:\n%s", b)
	}
	e.get(t, histA, "/cves/CVE-2026-5001", 404)
	e.get(t, histA, "/cves/CVE-2000-0001", 404)
	// the global viewer sees it too
	e.get(t, histG, "/cves/CVE-2026-5001", 200)
}
