package web

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

func TestPlanFactsNothingToInstall(t *testing.T) {
	t.Parallel()
	ts := []store.ProposalTarget{{VulnID: "CVE-1"}, {VulnID: "CVE-1"}, {VulnID: "CVE-2"}}
	none := fixplan.Plan{Groups: []fixplan.Group{{Upgrades: []fixplan.Upgrade{
		{Pkg: "a", Action: fixplan.ActionRemove},
		{Pkg: "b", Action: fixplan.ActionUpgrade, Target: "3", Note: "apt offers no version >= 3 (candidate: none)"}}}}}
	if c, p, ni := planFacts(ts, none); c != 2 || p != 2 || !ni {
		t.Errorf("cves=%d pkgs=%d noInstall=%v", c, p, ni)
	}
	some := fixplan.Plan{Groups: []fixplan.Group{{Upgrades: []fixplan.Upgrade{{Pkg: "a", Action: fixplan.ActionUpgrade, Target: "2", Note: "apt candidate data of this host is missing or stale"}}}}}
	if _, _, ni := planFacts(ts, some); ni {
		t.Error("plan with an upgrade target reported as nothing to install")
	}
}

func TestProposalPageSummaryAndList(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	withProposal(t, e)
	b := do(e, "GET", "/proposals", admin, nil).Body.String()
	if strings.Contains(b, "Why this rank") {
		t.Error("list still has the Why this rank column")
	}
	if !strings.Contains(b, `class="idlink"`) {
		t.Error("no tap-friendly id link")
	}
	d := do(e, "GET", "/proposals/1", admin, nil).Body.String()
	i := strings.Index(d, `class="card psum"`)
	j := strings.Index(d, "Proposed fix")
	if i < 0 || (j >= 0 && i > j) {
		t.Error("summary card missing or not before the plan")
	}
	if !strings.Contains(d, `class="rchips"`) || !strings.Contains(d, "<details") {
		t.Error("no reason chips or folded lists")
	}
	if strings.Contains(d, "&rarr;</td>") {
		t.Error("arrow column still present")
	}
}

func TestApprovalsEmptyState(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	b := do(e, "GET", "/approvals", admin, nil).Body.String()
	if !strings.Contains(b, "No approvals yet") || !strings.Contains(b, `href="/proposals"`) {
		t.Error("empty approvals page has no explanation or link")
	}
}

// With the warning box shown the long apt sentence is not repeated under every package; without the box it stays.
func TestPlanctxShortensNoCandidateNote(t *testing.T) {
	long := "apt offers no version >= 3 (candidate: none); run apt-get update first"
	rows := []planRow{{Pkg: "b", Note: long}, {Pkg: "c", Note: "other note"}}
	got := planctx(rows, true, true)
	if got[0].Note != "no candidate" || got[1].Note != "other note" {
		t.Errorf("boxed notes %q %q", got[0].Note, got[1].Note)
	}
	if rows[0].Note != long {
		t.Error("input rows were modified")
	}
	for _, c := range [][2]bool{{false, true}, {true, false}} {
		if g := planctx(rows, c[0], c[1]); g[0].Note != long {
			t.Errorf("no box (approvals=%v noInstall=%v): note shortened to %q", c[0], c[1], g[0].Note)
		}
	}
}

// The compact phone cards turn a <br> into a space instead of hiding it: protocol and SNI do not run together.
func TestCompactCardBreakIsASpace(t *testing.T) {
	css, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), `table.st.cm tr + tr > td br { content: " "; }`) || regexp.MustCompile(`td br \{ display: none`).Match(css) {
		t.Error("compact card does not turn <br> into a space")
	}
}
