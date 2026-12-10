package web

import (
	"regexp"
	"strings"
	"testing"
)

// An asset without a version lists every CVE of its product as "to assess" (136 for one
// router on a real network). The page asks for the version instead, and keeps the CVEs behind
// one collapsed line.
func TestAssetsWithUnknownVersionAskForIt(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	b := do(e.env, "GET", "/assets", uGViewer, nil).Body.String()
	if !strings.Contains(b, "is not known.</strong> PatchSight cannot tell which of its") || !strings.Contains(b, `href="#add-asset">Set the version</a>`) {
		t.Fatal("no call to action for an asset with an unknown version")
	}
	i := strings.Index(b, "CVE-2026-7002")
	if i < 0 {
		t.Fatal("the CVE is gone")
	}
	before := b[:i]
	open := strings.LastIndex(before, "<details class=\"more\">")
	closed := strings.LastIndex(before, "</details>")
	if open < 0 || open < closed {
		t.Error("the CVEs of an asset with an unknown version are not collapsed")
	}
	if !regexp.MustCompile(`Show all \d+ CVEs? of `).MatchString(b) {
		t.Error("the collapsed line does not say how many CVEs it holds")
	}
}
