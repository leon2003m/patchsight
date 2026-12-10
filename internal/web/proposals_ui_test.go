package web

import (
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
