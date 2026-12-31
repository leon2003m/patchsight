package store

// How a finding can be attacked and what it does. The values are fixed
// strings derived from validated Trivy data (see package vuln), never free
// text. "unknown" means Trivy gave no usable CVSS vector or CWE/title hint;
// it is never read as "harmless".
const (
	Unknown = "unknown"

	// Attack vector (CVSS AV metric). Order = exposure, most exposed first.
	VecNetwork  = "network"
	VecAdjacent = "adjacent"
	VecLocal    = "local"
	VecPhysical = "physical"

	// Privileges required (CVSS PR metric).
	PrivNone = "none"
	PrivLow  = "low"
	PrivHigh = "high"

	// User interaction (CVSS UI metric).
	UINone     = "none"
	UIRequired = "required"

	// Impact class, worst first.
	ImpactCodeExec   = "code-exec"
	ImpactAuthBypass = "auth-bypass"
	ImpactPrivesc    = "privesc"
	ImpactMemCorrupt = "memory-corruption"
	ImpactInfoLeak   = "info-leak"
	ImpactDoS        = "dos"
	ImpactOther      = "other"
)

// AttackVectors and Impacts list the known filter values, in display order.
var (
	AttackVectors = []string{VecNetwork, VecAdjacent, VecLocal, VecPhysical}
	Impacts       = []string{ImpactCodeExec, ImpactAuthBypass, ImpactPrivesc, ImpactMemCorrupt, ImpactInfoLeak, ImpactDoS, ImpactOther}
)

// ImpactLabel is the UI text of an impact class.
func ImpactLabel(c string) string {
	switch c {
	case ImpactCodeExec:
		return "code execution"
	case ImpactAuthBypass:
		return "auth bypass"
	case ImpactPrivesc:
		return "privilege escalation"
	case ImpactMemCorrupt:
		return "memory corruption (possibly code execution)"
	case ImpactInfoLeak:
		return "information leak"
	case ImpactDoS:
		return "denial of service"
	case ImpactOther:
		return "other"
	}
	return Unknown
}

// withDefaults fills the derived fields of a finding that has none (advisory
// findings, old callers) with "unknown".
func (f Finding) withDefaults() Finding {
	for _, p := range []*string{&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact} {
		if *p == "" {
			*p = Unknown
		}
	}
	return f
}

// impactRankSQL orders the impact column worst first.
const impactRankSQL = `CASE impact WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
 WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END`
