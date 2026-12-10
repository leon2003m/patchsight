package web

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The Do-now card says how many CVEs the listed updates fix. The act-now CVEs of the
// whole fleet are a larger number (on a real fleet 735 against 85): most of them have no
// fix yet or sit in container images, and no update in the list fixes them. The card
// must not say "They fix 735".
func TestFunnelDoesNotClaimUpdatesFixEveryActNowCVE(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	// a critical remote CVE in a container image with a fix (the one without a fix is "watch"): act-now, fixed by one image update
	b := vulnsBody(e, "/vulns")
	if !strings.Contains(b, "The updates fix 1 CVE. In all, 1 act-now CVE on 1 host is open. No update fixes the CVEs with no fix yet.") {
		t.Errorf("the card lacks the total of open act-now CVEs: %s", regexp.MustCompile(`<p>[^<]*In all[^<]*`).FindString(b))
	}
	// with one update in the list the card says what that update fixes
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-HFIX", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	b = vulnsBody(e, "/vulns")
	if !strings.Contains(b, "The updates fix 2 CVEs. In all, 2 act-now CVEs on 1 host are open.") {
		t.Errorf("update total: %s", regexp.MustCompile(`<p>The updates fix[^<]*`).FindString(b))
	}
}
