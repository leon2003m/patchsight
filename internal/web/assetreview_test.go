package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func reviewForm(cve, verdict, note string) url.Values {
	f := url.Values{"note": {note}}
	if cve != "" {
		f.Set("cve", cve)
		f.Set("verdict", verdict)
	}
	return f
}

func reviewCount(t *testing.T, e *leakEnv) int {
	t.Helper()
	rs, err := e.st.LatestAssetReviewsScoped(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	return len(rs)
}

func TestAssetPageGetCrossTenantIs404(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, id := range []string{"bravo-fw", "no-such-asset"} {
			w := do(e.env, "GET", "/assets/"+id, h, nil)
			if w.Code != http.StatusNotFound {
				t.Errorf("%s GET %s: %d, want 404", name, id, w.Code)
			}
			for _, bad := range []string{"bravo", "ops-b", "CVE-2026-7002", "bravo-secret-reason"} {
				if strings.Contains(w.Body.String(), bad) {
					t.Errorf("%s GET %s leaks %q", name, id, bad)
				}
			}
		}
		if w := do(e.env, "GET", "/assets/alpha-fw", h, nil); w.Code != http.StatusOK {
			t.Errorf("%s own asset: %d", name, w.Code)
		}
	}
	for name, h := range map[string]http.Header{"g-viewer": uGViewer, "g-admin": uGAdmin} {
		for _, id := range []string{"alpha-fw", "bravo-fw"} {
			if w := do(e.env, "GET", "/assets/"+id, h, nil); w.Code != http.StatusOK {
				t.Errorf("%s GET %s: %d", name, id, w.Code)
			}
		}
	}
	if w := do(e.env, "GET", "/assets/alpha-fw", uNobody, nil); w.Code != http.StatusForbidden {
		t.Errorf("nobody: %d, want 403", w.Code)
	}
}

func TestAssetReviewPostRules(t *testing.T) {
	t.Parallel()
	post := func(e *leakEnv, h http.Header, id string, f url.Values) int {
		return e.postForm(t, h, "/assets/"+id+"/review", f).Code
	}
	t.Run("another tenant's asset is 404 and nothing is written", func(t *testing.T) {
		e := newLeakEnv(t)
		// (a viewer never reaches the handler: the route itself is admin only, 403)
		for _, h := range []http.Header{uAAdmin} {
			for _, id := range []string{"bravo-fw", "no-such-asset"} {
				if c := post(e, h, id, reviewForm("CVE-2026-7002", store.ReviewNotAffected, "x")); c != http.StatusNotFound {
					t.Errorf("%s: %d, want 404", id, c)
				}
				if c := post(e, h, id, reviewForm("", "", "x")); c != http.StatusNotFound {
					t.Errorf("%s asset-level: %d, want 404", id, c)
				}
			}
		}
		if n := reviewCount(t, e); n != 0 {
			t.Errorf("%d reviews written", n)
		}
		if es, _ := e.st.AuditList(context.Background(), 50); len(es) != 0 {
			for _, a := range es {
				if a.Action == "asset_review" {
					t.Errorf("audit entry for a refused review: %+v", a)
				}
			}
		}
	})
	t.Run("viewers are 403", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, h := range []http.Header{uAViewer, uGViewer} {
			if c := post(e, h, "alpha-fw", reviewForm("CVE-2026-7001", store.ReviewNotAffected, "x")); c != http.StatusForbidden {
				t.Errorf("viewer: %d, want 403", c)
			}
		}
		if n := reviewCount(t, e); n != 0 {
			t.Errorf("%d reviews written", n)
		}
	})
	t.Run("role follows the asset's tenant", func(t *testing.T) {
		e := newLeakEnv(t)
		mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
		if c := post(e, mixed, "alpha-fw", reviewForm("CVE-2026-7001", store.ReviewMitigated, "x")); c != http.StatusForbidden {
			t.Errorf("review in the tenant it only views: %d, want 403", c)
		}
		if c := post(e, mixed, "bravo-fw", reviewForm("CVE-2026-7002", store.ReviewMitigated, "vendor fixed it")); c != http.StatusSeeOther {
			t.Errorf("review in the tenant it administers: %d, want 303", c)
		}
	})
	t.Run("admin reviews, the audit log gets the tenant, input is checked", func(t *testing.T) {
		e := newLeakEnv(t)
		for name, f := range map[string]url.Values{
			"no note":       reviewForm("CVE-2026-7001", store.ReviewNotAffected, ""),
			"unknown cve":   reviewForm("CVE-NONE", store.ReviewNotAffected, "x"),
			"bad verdict":   reviewForm("CVE-2026-7001", "fine", "x"),
			"ack on a cve":  reviewForm("CVE-2026-7001", store.ReviewAck, "x"),
			"empty asset":   reviewForm("", "", ""),
			"other tenants": reviewForm("CVE-2026-7002", store.ReviewNotAffected, "x"), // a CVE only bravo has
		} {
			if c := post(e, uAAdmin, "alpha-fw", f); c != http.StatusBadRequest {
				t.Errorf("%s: %d, want 400", name, c)
			}
		}
		if n := reviewCount(t, e); n != 0 {
			t.Fatalf("%d reviews written by refused input", n)
		}
		if c := post(e, uAAdmin, "alpha-fw", reviewForm("CVE-2026-7001", store.ReviewNotAffected, "not exposed")); c != http.StatusSeeOther {
			t.Fatalf("review: %d", c)
		}
		if c := post(e, uAAdmin, "alpha-fw", reviewForm("", "", "quarterly review")); c != http.StatusSeeOther {
			t.Fatalf("asset review: %d", c)
		}
		rs, _ := e.st.LatestAssetReviewsScoped(context.Background(), store.AllScope)
		if len(rs) != 2 || rs[0].User != "a-admin@x" {
			t.Fatalf("reviews: %+v", rs)
		}
		n := 0
		es, _ := e.st.AuditList(context.Background(), 50)
		for _, a := range es {
			if a.Action == "asset_review" {
				n++
				if a.Actor != "a-admin@x" || !strings.Contains(a.Params, "tenant=a") || a.Target != "asset:alpha-fw" {
					t.Errorf("audit entry: %+v", a)
				}
			}
		}
		if n != 2 {
			t.Errorf("asset_review audit entries: %d", n)
		}
		if err := e.st.Verify(context.Background()); err != nil {
			t.Errorf("audit chain: %v", err)
		}
	})
	t.Run("csrf and origin still apply", func(t *testing.T) {
		e := newLeakEnv(t)
		c, _ := e.session(t, uAAdmin)
		f := reviewForm("CVE-2026-7001", store.ReviewNotAffected, "x")
		f.Set("csrf_token", "wrong")
		if w := do(e.env, "POST", "/assets/alpha-fw/review", withOrigin(uAAdmin), f, c); w.Code != http.StatusForbidden {
			t.Errorf("bad csrf: %d", w.Code)
		}
		_, tok := e.session(t, uAAdmin)
		f.Set("csrf_token", tok)
		if w := do(e.env, "POST", "/assets/alpha-fw/review", uAAdmin, f, c); w.Code != http.StatusForbidden {
			t.Errorf("no origin: %d", w.Code)
		}
		if n := reviewCount(t, e); n != 0 {
			t.Errorf("%d reviews written", n)
		}
	})
}

func TestAssetReviewShowsOnPagesAndCounts(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	body := func(h http.Header, p string) string { return do(e.env, "GET", p, h, nil).Body.String() }
	// the front page line: own counts only
	if b := body(uAViewer, "/hosts"); !strings.Contains(b, "External assets:") || !strings.Contains(b, "1 affected, 0 to assess, 1 review due") {
		t.Errorf("tenant a front page line: %s", between(b, "External assets", "</p>"))
	}
	if b := body(uGViewer, "/hosts"); !strings.Contains(b, "1 affected, 1 to assess, 2 review due") {
		t.Errorf("global front page line: %s", between(b, "External assets", "</p>"))
	}
	// the review form is for admins only
	if b := body(uAViewer, "/assets/alpha-fw"); strings.Contains(b, `name="verdict"`) || strings.Contains(b, "csrf_token") {
		t.Error("viewer sees the review form")
	}
	if b := body(uAAdmin, "/assets/alpha-fw"); !strings.Contains(b, `name="verdict"`) || !strings.Contains(b, `action="/assets/alpha-fw/review"`) {
		t.Error("admin does not see the review form")
	}
	if c := e.postForm(t, uAAdmin, "/assets/alpha-fw/review", reviewForm("CVE-2026-7001", store.ReviewNotAffected, "closed port <b>x</b>")).Code; c != http.StatusSeeOther {
		t.Fatal(c)
	}
	if c := e.postForm(t, uAAdmin, "/assets/alpha-fw/review", reviewForm("", "", "ack")).Code; c != http.StatusSeeOther {
		t.Fatal(c)
	}
	page := body(uAViewer, "/assets/alpha-fw")
	if !strings.Contains(page, "not_affected</strong> (review)") || !strings.Contains(page, "a-admin@x") {
		t.Errorf("silenced finding not shown as reviewed")
	}
	if strings.Contains(page, "<b>x</b>") || !strings.Contains(page, "&lt;b&gt;x&lt;/b&gt;") {
		t.Error("the note is not escaped")
	}
	if strings.Contains(strings.ToLower(page), "clean") {
		t.Error("asset page says clean")
	}
	if b := body(uAViewer, "/hosts"); !strings.Contains(b, "0 affected, 0 to assess, 0 review due") {
		t.Errorf("front page after the review: %s", between(b, "External assets", "</p>"))
	}
	if b := body(uAViewer, "/assets"); !strings.Contains(b, "1 reviewed") || !strings.Contains(b, "by a-admin@x") {
		t.Error("list does not show the review")
	}
	// the other tenant's numbers did not move
	if b := body(uGViewer, "/hosts"); !strings.Contains(b, "0 affected, 1 to assess, 1 review due") {
		t.Errorf("global front page after: %s", between(b, "External assets", "</p>"))
	}
	// a changed feed entry brings it back: the finding row's hash changes
	f := store.AssetFinding{AssetID: "alpha-fw", VulnID: "CVE-2026-7001", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "alpha reason", FeedHash: "new-entry"}
	if err := e.st.ReplaceAssetFindings(context.Background(), "alpha-fw", []store.AssetFinding{f}); err != nil {
		t.Fatal(err)
	}
	if b := body(uAViewer, "/hosts"); !strings.Contains(b, "1 affected, 0 to assess, 0 review due") {
		t.Errorf("front page after a feed change: %s", between(b, "External assets", "</p>"))
	}
	if b := body(uAViewer, "/assets/alpha-fw"); !strings.Contains(b, "no longer counts") {
		t.Error("outdated review not shown")
	}
}

func TestFrontPageAssetLineOffWithoutAssets(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if b := do(e, "GET", "/hosts", admin, nil).Body.String(); strings.Contains(b, "External assets") {
		t.Error("line shown with the feature off")
	}
}

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return "(missing)"
	}
	j := strings.Index(s[i:], to)
	if j < 0 {
		return s[i:]
	}
	return s[i : i+j]
}
