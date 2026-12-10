package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// A CVE id on a proposal page must lead to a page that exists. Once the fix is
// installed and rescanned the CVE has no finding left in scope: /cves/{id} must not
// be a dead end for the CVE ids that the proposal page of the same viewer lists.
func TestProposalCVELinksAreNotDeadEndsAfterFix(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	p := withProposal(t, e)
	ctx := context.Background()
	// the fix is installed: the next scan has neither finding
	if err := e.st.SaveScan(ctx, "web1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	w := do(e, "GET", store.ProposalPath(p.ID), viewer, nil)
	if w.Code != 200 {
		t.Skipf("the proposal page is gone after the fix (%d): no link to check", w.Code)
	}
	n := 0
	for _, m := range anchorRE.FindAllStringSubmatch(w.Body.String(), -1) {
		if !strings.HasPrefix(m[1], "/cves/") {
			continue
		}
		n++
		if c := do(e, "GET", m[1], viewer, nil).Code; c != 200 {
			t.Errorf("proposal page links %s, which is %d", m[1], c)
		}
	}
	if n == 0 {
		t.Error("no CVE link on the proposal page: the test checks nothing")
	}
}
