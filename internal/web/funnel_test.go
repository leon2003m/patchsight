package web

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func funnelRow(t *testing.T, b, sev string) (fixable, nofix string, links []string) {
	t.Helper()
	re := regexp.MustCompile(`<span class="sev-` + sev + `">` + sev + `</span></td><td class="num"><a href="([^"]*)">(\d+)</a></td><td class="num"><a href="([^"]*)">(\d+)</a>`)
	m := re.FindStringSubmatch(b)
	if m == nil {
		t.Fatalf("no funnel row for %s", sev)
	}
	return m[2], m[4], []string{m[1], m[3]}
}

func TestVulnsFunnelLevels(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	b := vulnsBody(e, "/vulns")
	// no package update is urgent (no KEV, the host findings are LOW and local); the fixable critical finding of the image is one image update
	for _, want := range []string{`aria-label="What to do first"`, ">Do now<", ">Matters<", ">Background<",
		`<td>Packages</td><td class="num">0</td>`, `<td>Images</td><td class="num"><a href="#do-now-images">1</a> <span class="of">in 1 container</span></td>`} {
		if !strings.Contains(b, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if strings.Contains(b, `id="do-now-list"`) {
		t.Error("an empty update list is shown")
	}
	// level 2: the critical findings of the container image, split by fix
	fx, nf, links := funnelRow(t, b, "CRITICAL")
	if fx != "1" || nf != "1" {
		t.Errorf("critical: fixable %s, no fix %s, want 1 and 1", fx, nf)
	}
	if links[0] != "/vulns?view=findings&amp;severity=CRITICAL&amp;fix=available" || links[1] != "/vulns?view=findings&amp;severity=CRITICAL&amp;fix=none" {
		t.Errorf("critical links: %v", links)
	}
	if fx, nf, _ := funnelRow(t, b, "HIGH"); fx != "0" || nf != "0" {
		t.Errorf("high: %s %s", fx, nf)
	}
	// level 3 holds the LOW findings (one with a fix, one without): a number, a link, a split
	if fx, nf, links := funnelRow(t, b, "LOW"); fx != "1" || nf != "1" || !strings.Contains(links[0], "severity=LOW") {
		t.Errorf("low: %s %s %v", fx, nf, links)
	}
	if !strings.Contains(b, `<span class="of">open findings of medium or low severity</span>`) || !strings.Contains(b, `<div class="v">2 <span class="of">`) {
		t.Error("level 3 total is wrong")
	}
	if !strings.Contains(b, "How this is counted") || !strings.Contains(b, "Nothing is hidden.") {
		t.Error("the explanation is gone")
	}
}

func TestVulnsFunnelUpdateList(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-HFIX", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	b := vulnsBody(e, "/vulns")
	for _, want := range []string{
		`<td>Packages</td><td class="num"><a href="#do-now-list">1</a></td>`,
		`id="do-now-list"`,
		`<a href="/hosts/web1">web1</a>`,
		`<code>bash</code>`,
		`<td class="num">1</td>`,
		`href="/vulns?view=findings&amp;host=web1&amp;q=bash&amp;fix=available"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("lacks %q", want)
		}
	}
	// the severity column sorts by rank, not by its text (LOW is rank 3; as text it would come before MEDIUM)
	if !strings.Contains(b, `<td data-sort="3"><span class="sev-LOW">LOW</span></td>`) {
		t.Errorf("the worst severity cell has no sort key: %s", regexp.MustCompile(`<td[^>]*><span class="sev-LOW">LOW</span></td>`).FindString(b))
	}
	// a filtered page is a drill-down: the list leads and the funnel is not rendered
	for _, p := range []string{"/vulns?host=web1", "/vulns?severity=HIGH"} {
		if b := vulnsBody(e, p); strings.Contains(b, `class="funnel"`) || !strings.Contains(b, `id="drill-title"`) {
			t.Errorf("%s: should be a drill-down without the funnel", p)
		}
	}
}
