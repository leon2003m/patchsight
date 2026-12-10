package web

import (
	"strings"
	"testing"
)

// A plan whose packages apt cannot install (on a real host: two removals and one package
// without a candidate) was shown as "Updates to install now: 3" and "Install 3 package
// updates" with a "Nothing to install" banner under it.
func TestHostOverviewDoesNotPromiseAnInstallThatIsNotPossible(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	withProposal(t, e)
	b := getBody(t, e, viewer, "/hosts/web1")
	if !strings.Contains(b, "Install 1 package update") {
		t.Fatal("the installable plan lost its heading")
	}
	dropCandidates(t, e)
	b = getBody(t, e, viewer, "/hosts/web1")
	if strings.Contains(b, "Install 1 package update") || !strings.Contains(b, "<strong>Nothing to install</strong>") {
		t.Errorf("heading still promises an install")
	}
	if !strings.Contains(b, `0 <span class="of">installable</span>`) {
		t.Errorf("the Updates to install now card does not say 0")
	}
}
