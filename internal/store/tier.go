package store

import "slices"

// Priority tiers: how urgently a finding needs action. Derived, never stored
// (the rules can change without a migration). The owner runs apps with small
// user bases, so "remotely exploitable without login, runs code or leaks data"
// means act now and a local privilege escalation can wait. A data leak counts
// as much as code execution (owner, 2026-11-11): what leaks decides the damage.
//
//	now   network vector AND no (or unknown) privileges needed AND impact code
//	      execution, auth bypass, memory corruption, or an info leak that is
//	      not severity LOW. No fix yet: shut down or isolate.
//	plan  known non-network vector (local, physical, adjacent) AND NOT an info
//	      leak AND ONE of: impact dos or other; severity LOW; or (local only) a
//	      privilege escalation of severity MEDIUM or LOW.
//	soon  everything else, in particular network with login or user
//	      interaction, every non-network info leak, a LOW network info leak,
//	      local privesc HIGH/CRITICAL, and ANY finding whose
//	      vector or impact is unknown (a false alarm beats a missed
//	      vulnerability).
//	watch the finding would be "now" by the rules above but no fixed version
//	      exists and the CVE is not on CISA KEV. A KEV finding stays "now" without
//	      a fix (the action is a mitigation). An end-of-life package that should be
//	      removed also stays "now" (the removal is the action).
const (
	TierNow  = "now"
	TierSoon = "soon"
	TierPlan = "plan"
	// TierWatch is a finding that would be "now" but has no fixed version and is
	// not on the CISA KEV catalog: nothing to install, so it is not an action
	// of today. It is listed and counted like any other tier. When a fix appears
	// it becomes "now" at once.
	TierWatch = "watch"
)

// Tiers lists the tiers, most urgent first.
var Tiers = []string{TierNow, TierSoon, TierPlan, TierWatch}

// TierLabel is the UI text of a tier.
func TierLabel(t string) string {
	switch t {
	case TierNow:
		return "Now"
	case TierSoon:
		return "Soon"
	case TierPlan:
		return "Plan"
	case TierWatch:
		return "Watch"
	}
	return t
}

// TierRank orders tiers, now first; anything else sorts last.
func TierRank(t string) int {
	if i := slices.Index(Tiers, t); i >= 0 {
		return i
	}
	return len(Tiers)
}

// Priority derives the tier from the fields of a finding (see the rules
// above). Empty strings count as unknown.
func Priority(severity, vector, priv, impact string) string {
	if !slices.Contains(AttackVectors, vector) || !slices.Contains(Impacts, impact) {
		return TierSoon
	}
	if vector == VecNetwork {
		if priv != PrivLow && priv != PrivHigh && (impact == ImpactCodeExec || impact == ImpactAuthBypass || impact == ImpactMemCorrupt ||
			(impact == ImpactInfoLeak && severity != "LOW")) {
			return TierNow
		}
		return TierSoon
	}
	switch {
	case impact == ImpactInfoLeak:
		return TierSoon
	case impact == ImpactDoS || impact == ImpactOther:
		return TierPlan
	case severity == "LOW":
		return TierPlan
	case vector == VecLocal && impact == ImpactPrivesc && severity == "MEDIUM":
		return TierPlan
	}
	return TierSoon
}

// PriorityFix is Priority with the fix and KEV facts: a finding that would be
// "now" but has no fixed version and is not on KEV is "watch".
func PriorityFix(severity, vector, priv, impact string, hasFix, kev bool) string {
	t := Priority(severity, vector, priv, impact)
	if t == TierNow && !hasFix && !kev {
		return TierWatch
	}
	return t
}

// Priority is the tier of the container-image finding.
func (f ImageFinding) Priority() string {
	if f.Vex != nil && f.Vex.Lowered {
		return TierPlan
	}
	return PriorityFix(f.Severity, f.AttackVector, f.PrivRequired, f.Impact, f.FixedVersion != "", f.KEV)
}

// Priority is the tier of the proposal's CVE (old proposals without the
// fields read as unknown, so "soon").
func (t ProposalTarget) Priority() string {
	return PriorityFix(t.Severity, t.AttackVector, t.PrivRequired, t.Impact, t.FixedVersion != "", t.KEV)
}

// WorstTier is the most urgent tier among the proposal's CVEs ("" if none).
func (p Proposal) WorstTier() string {
	worst := ""
	for _, t := range p.Targets {
		if tr := t.Priority(); worst == "" || TierRank(tr) < TierRank(worst) {
			worst = tr
		}
	}
	return worst
}
