package store

import "testing"

func TestPriority(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                   string
		sev, vec, priv, impact string
		want                   string
	}{
		{"network no login code exec", "LOW", VecNetwork, PrivNone, ImpactCodeExec, TierNow},
		{"network no login auth bypass", "MEDIUM", VecNetwork, PrivNone, ImpactAuthBypass, TierNow},
		{"network no login memory corruption", "HIGH", VecNetwork, PrivNone, ImpactMemCorrupt, TierNow},
		{"network login low code exec", "CRITICAL", VecNetwork, PrivLow, ImpactCodeExec, TierSoon},
		{"network priv unknown code exec", "CRITICAL", VecNetwork, Unknown, ImpactCodeExec, TierNow},
		{"network no login privesc", "HIGH", VecNetwork, PrivNone, ImpactPrivesc, TierSoon},
		{"network no login dos", "HIGH", VecNetwork, PrivNone, ImpactDoS, TierSoon},
		{"network no login info leak low", "LOW", VecNetwork, PrivNone, ImpactInfoLeak, TierSoon},
		{"network no login info leak medium", "MEDIUM", VecNetwork, PrivNone, ImpactInfoLeak, TierNow},
		{"network priv unknown info leak high", "HIGH", VecNetwork, "unknown", ImpactInfoLeak, TierNow},
		{"network login info leak high", "HIGH", VecNetwork, PrivLow, ImpactInfoLeak, TierSoon},
		{"local info leak low", "LOW", VecLocal, PrivLow, ImpactInfoLeak, TierSoon},
		{"network low severity other", "LOW", VecNetwork, PrivNone, ImpactOther, TierSoon},
		{"local privesc high", "HIGH", VecLocal, PrivLow, ImpactPrivesc, TierSoon},
		{"local privesc critical", "CRITICAL", VecLocal, PrivLow, ImpactPrivesc, TierSoon},
		{"local privesc medium", "MEDIUM", VecLocal, PrivLow, ImpactPrivesc, TierPlan},
		{"local privesc low", "LOW", VecLocal, PrivLow, ImpactPrivesc, TierPlan},
		{"local privesc unknown severity", "UNKNOWN", VecLocal, PrivLow, ImpactPrivesc, TierSoon},
		{"local code exec high", "HIGH", VecLocal, PrivLow, ImpactCodeExec, TierSoon},
		{"local code exec low", "LOW", VecLocal, PrivLow, ImpactCodeExec, TierPlan},
		{"local dos high", "HIGH", VecLocal, PrivLow, ImpactDoS, TierPlan},
		{"local info leak critical", "CRITICAL", VecLocal, PrivNone, ImpactInfoLeak, TierSoon},
		{"physical other", "HIGH", VecPhysical, PrivNone, ImpactOther, TierPlan},
		{"adjacent dos", "MEDIUM", VecAdjacent, PrivNone, ImpactDoS, TierPlan},
		{"adjacent code exec high", "HIGH", VecAdjacent, PrivNone, ImpactCodeExec, TierSoon},
		{"adjacent code exec low", "LOW", VecAdjacent, PrivNone, ImpactCodeExec, TierPlan},
		{"unknown vector", "LOW", Unknown, PrivNone, ImpactDoS, TierSoon},
		{"empty vector", "LOW", "", "", ImpactDoS, TierSoon},
		{"unknown impact local low", "LOW", VecLocal, PrivLow, Unknown, TierSoon},
		{"unknown impact network", "HIGH", VecNetwork, PrivNone, Unknown, TierSoon},
		{"nothing known", "UNKNOWN", Unknown, Unknown, Unknown, TierSoon},
	} {
		if got := Priority(c.sev, c.vec, c.priv, c.impact); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestWorstTier(t *testing.T) {
	t.Parallel()
	if (Proposal{}).WorstTier() != "" {
		t.Error("empty proposal has a tier")
	}
	p := Proposal{Targets: []ProposalTarget{
		{Severity: "LOW", AttackVector: VecLocal, Impact: ImpactDoS},
		{Severity: "HIGH", AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec, FixedVersion: "2"},
		{Severity: "HIGH"},
	}}
	if p.WorstTier() != TierNow {
		t.Errorf("worst %q", p.WorstTier())
	}
	p.Targets = p.Targets[:1]
	if p.WorstTier() != TierPlan {
		t.Errorf("worst %q", p.WorstTier())
	}
}
