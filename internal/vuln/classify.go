package vuln

import (
	"regexp"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// This file derives "how can it be attacked and what does it do" from the
// validated CVSS vectors and CWE ids of a Trivy finding. The rule of the
// project: a false alarm beats a missed vulnerability, so across sources the
// most exposed vector wins and a finding that matches several impact classes
// gets the worst one.

const maxVectorBytes = 256

var (
	reCWE = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	// CVSS v3.x and v4.0: metric:value pairs, letters only. Strict shape, the
	// values are checked metric by metric in parseVector.
	reVectorV34 = regexp.MustCompile(`^CVSS:(3\.[01]|4\.0)(/[A-Za-z]{1,3}:[A-Za-z]{1,2}){4,40}$`)
	// CVSS v2: AV:N/AC:L/Au:N/C:P/I:P/A:P (older CVEs often have only this).
	reVectorV2 = regexp.MustCompile(`^AV:[LAN]/AC:[HML]/Au:[NSM]/C:[NPC]/I:[NPC]/A:[NPC]$`)
)

// cvssAxes is what the derivation takes from one vector.
type cvssAxes struct{ av, pr, ui string }

// parseVector reads attack vector, privileges required and user interaction
// from a CVSS v2/v3.x/v4.0 vector. ok=false when it is not a well formed
// vector with a valid AV metric (nothing is guessed from a malformed one). A
// missing or invalid PR/UI metric gives "unknown" for that axis only.
func parseVector(v string) (cvssAxes, bool) {
	if len(v) > maxVectorBytes {
		return cvssAxes{}, false
	}
	m := map[string]string{}
	switch {
	case reVectorV34.MatchString(v):
		for _, kv := range strings.Split(v, "/")[1:] {
			k, val, _ := strings.Cut(kv, ":")
			if _, dup := m[k]; dup {
				return cvssAxes{}, false
			}
			m[k] = val
		}
	case reVectorV2.MatchString(v):
		for _, kv := range strings.Split(v, "/") {
			k, val, _ := strings.Cut(kv, ":")
			m[k] = val
		}
		// v2 has no PR/UI: authentication stands in for privileges.
		m["PR"] = map[string]string{"N": "N", "S": "L", "M": "L"}[m["Au"]]
	default:
		return cvssAxes{}, false
	}
	a := cvssAxes{
		av: map[string]string{"N": store.VecNetwork, "A": store.VecAdjacent, "L": store.VecLocal, "P": store.VecPhysical}[m["AV"]],
		pr: map[string]string{"N": store.PrivNone, "L": store.PrivLow, "H": store.PrivHigh}[m["PR"]],
		// v3 UI:N/R, v4 UI:N/P(assive)/A(ctive). v2 has none.
		ui: map[string]string{"N": store.UINone, "R": store.UIRequired, "P": store.UIRequired, "A": store.UIRequired}[m["UI"]],
	}
	if a.av == "" {
		return cvssAxes{}, false
	}
	if a.pr == "" {
		a.pr = store.Unknown
	}
	if a.ui == "" {
		a.ui = store.Unknown
	}
	return a, true
}

// Exposure ranks: higher = more exposed. A more permissive PR / UI breaks ties.
// An unknown PR / UI ranks as the most exposed value, as the tier rules count
// unknown privileges as none (store/tier.go).
func (a cvssAxes) rank() [3]int {
	av := map[string]int{store.VecNetwork: 4, store.VecAdjacent: 3, store.VecLocal: 2, store.VecPhysical: 1}[a.av]
	pr := map[string]int{store.PrivNone: 3, store.Unknown: 3, store.PrivLow: 2, store.PrivHigh: 1}[a.pr]
	ui := map[string]int{store.UINone: 2, store.Unknown: 2, store.UIRequired: 1}[a.ui]
	return [3]int{av, pr, ui}
}

// attackSurface picks the most exposed valid vector over all sources (network
// > adjacent > local > physical; ties: fewer privileges, then no user
// interaction) and returns its axes. All "unknown" when no source has a usable
// vector. Sources are visited in name order so the result is deterministic.
func attackSurface(sources map[string][]string) (axes cvssAxes, remoteUnauth bool) {
	best := cvssAxes{store.Unknown, store.Unknown, store.Unknown}
	var bestRank [3]int
	names := make([]string, 0, len(sources))
	for n := range sources {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		for _, v := range sources[n] {
			a, ok := parseVector(v)
			if !ok {
				continue
			}
			if r := a.rank(); best.av == store.Unknown || slices.Compare(r[:], bestRank[:]) > 0 {
				best, bestRank = a, r
			}
		}
	}
	return best, best.av == store.VecNetwork && best.pr == store.PrivNone
}

// cweClass maps the CWE ids that matter to an impact class. Deliberately
// small: one line per class, only the common weaknesses. Anything else with a
// valid CWE is "other" (a CWE says what the bug is, not always what it
// allows), and no CWE plus no keyword is "unknown".
var cweClass = map[string]string{
	// code execution: injection, deserialization, unrestricted upload
	"CWE-77": store.ImpactCodeExec, "CWE-78": store.ImpactCodeExec, "CWE-94": store.ImpactCodeExec,
	"CWE-95": store.ImpactCodeExec, "CWE-98": store.ImpactCodeExec, "CWE-502": store.ImpactCodeExec,
	"CWE-434": store.ImpactCodeExec,
	// authentication / authorization bypass
	"CWE-287": store.ImpactAuthBypass, "CWE-288": store.ImpactAuthBypass, "CWE-290": store.ImpactAuthBypass,
	"CWE-294": store.ImpactAuthBypass, "CWE-306": store.ImpactAuthBypass, "CWE-862": store.ImpactAuthBypass,
	"CWE-863": store.ImpactAuthBypass,
	// privilege escalation: privilege management, permissions
	"CWE-250": store.ImpactPrivesc, "CWE-266": store.ImpactPrivesc, "CWE-269": store.ImpactPrivesc,
	"CWE-272": store.ImpactPrivesc, "CWE-273": store.ImpactPrivesc, "CWE-732": store.ImpactPrivesc,
	// memory corruption (shown as "possibly code execution")
	"CWE-119": store.ImpactMemCorrupt, "CWE-120": store.ImpactMemCorrupt, "CWE-121": store.ImpactMemCorrupt,
	"CWE-122": store.ImpactMemCorrupt, "CWE-124": store.ImpactMemCorrupt, "CWE-131": store.ImpactMemCorrupt,
	"CWE-190": store.ImpactMemCorrupt, "CWE-415": store.ImpactMemCorrupt, "CWE-416": store.ImpactMemCorrupt,
	"CWE-787": store.ImpactMemCorrupt,
	// information leak (incl. out-of-bounds read)
	"CWE-125": store.ImpactInfoLeak, "CWE-200": store.ImpactInfoLeak, "CWE-201": store.ImpactInfoLeak,
	"CWE-209": store.ImpactInfoLeak, "CWE-212": store.ImpactInfoLeak, "CWE-532": store.ImpactInfoLeak,
	// denial of service: resource exhaustion, NULL dereference, endless loops
	"CWE-400": store.ImpactDoS, "CWE-476": store.ImpactDoS, "CWE-617": store.ImpactDoS,
	"CWE-674": store.ImpactDoS, "CWE-770": store.ImpactDoS, "CWE-772": store.ImpactDoS,
	"CWE-835": store.ImpactDoS, "CWE-1333": store.ImpactDoS,
}

// titleKeywords are lower-case substrings of a CVE title per class.
var titleKeywords = []struct {
	class string
	words []string
}{
	{store.ImpactCodeExec, []string{"remote code execution", "arbitrary code", "code execution", "command injection", "execute arbitrary", "code injection"}},
	{store.ImpactAuthBypass, []string{"authentication bypass", "bypass authentication", "authorization bypass", "missing authentication", "improper authentication"}},
	{store.ImpactPrivesc, []string{"privilege escalation", "escalation of privilege", "elevation of privilege", "gain privileges", "gain root"}},
	{store.ImpactMemCorrupt, []string{"buffer overflow", "heap overflow", "use-after-free", "use after free", "out-of-bounds write", "double free", "memory corruption"}},
	{store.ImpactInfoLeak, []string{"information disclosure", "information leak", "out-of-bounds read", "sensitive information"}},
	{store.ImpactDoS, []string{"denial of service", "denial-of-service", "infinite loop", "resource exhaustion"}},
}

// impactOrder is worst first; the first class that matches wins.
var impactOrder = []string{store.ImpactCodeExec, store.ImpactAuthBypass, store.ImpactPrivesc,
	store.ImpactMemCorrupt, store.ImpactInfoLeak, store.ImpactDoS, store.ImpactOther}

// classifyImpact derives the impact class from validated CWE ids and the title.
// Both are looked at and the worst class wins. A valid CWE without a mapping
// (and no keyword) is "other"; nothing at all is "unknown".
func classifyImpact(cwes []string, title string) string {
	got := map[string]bool{}
	for _, c := range cwes {
		if cl, ok := cweClass[c]; ok {
			got[cl] = true
		} else {
			got[store.ImpactOther] = true
		}
	}
	t := strings.ToLower(title)
	for _, k := range titleKeywords {
		if slices.ContainsFunc(k.words, func(w string) bool { return strings.Contains(t, w) }) {
			got[k.class] = true
		}
	}
	for _, c := range impactOrder {
		if got[c] {
			return c
		}
	}
	return store.Unknown
}

// cleanCWEs keeps the well formed CWE ids ("CWE-79"), at most 20, no duplicates.
func cleanCWEs(in []string) []string {
	var out []string
	for _, c := range in {
		if len(c) <= 12 && reCWE.MatchString(c) && !slices.Contains(out, c) && len(out) < 20 {
			out = append(out, c)
		}
	}
	return out
}
