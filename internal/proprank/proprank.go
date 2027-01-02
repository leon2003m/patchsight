// Package proprank is the one place that orders fix proposals. The /proposals
// page, the MCP list_proposals tool and get_proposal's rank all use it, so they
// show the same order.
//
// Only open proposals are ranked. The comparison is lexicographic, most
// important key first:
//
//  0. priority bucket (exposure weighs more than any other signal): 0 = KEV on
//     an exposed host, 1 = exposed host with worst tier now (no KEV), 2 = KEV
//     on an internal host, 3 = everything else. Exposed = internet, dmz or
//     unknown (when in doubt a host counts as exposed); internal = lan, mgmt.
//     The keys below only order proposals inside one bucket.
//  1. KEV: any target's CVE is in the CISA known-exploited catalog (yes
//     first), then the number of such targets (more first)
//  2. worst priority tier among the targets (now < soon < plan)
//  3. host exposure: internet, then dmz and unknown (equal: when in doubt a
//     host counts as exposed), then lan, then mgmt
//  4. number of targets in the worst tier (more first), then number of
//     remote unauthenticated targets among those (more first)
//  5. highest EPSS score among the targets, rounded to 2 decimals (higher
//     first; no data counts as 0)
//  6. worst severity (CRITICAL > HIGH > MEDIUM > LOW > unknown)
//  7. fix certainty: every target has one clear fixed version newer than
//     the installed one (fixplan.ChooseTargetFor gives no note) before the rest
//  8. disruption cost: no reboot before restart services before reboot
//     (fixplan.Disruption, which uses the fixplan hint rules)
//  9. distinct CVE ids (more first)
//  10. older proposal first, then lower id
//
// KEV, EPSS and exposure come in as Signals (see Source). With every feed and
// the exposure file off, Signals is the zero value and the order is the one
// of stage 1 (keys 1, 3 and 5 then tie for every proposal).
package proprank

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

// MaxOpen bounds the fallback of Page and Of for a Lister that keeps no stored
// ranks (no RankStore): they load the newest MaxOpen open proposals of the
// caller's scope and rank them in the request. With a RankStore the background
// ranking (Refresher) stores the ranks of all open proposals and a request only
// reads them, so this bound does not apply there.
const MaxOpen = 2000

// Keys are the values the order is built from.
type Keys struct {
	KEV                 bool     `json:"kev" jsonschema:"at least one target's CVE is in the CISA known-exploited (KEV) catalog; false also when the KEV feed is off or has no data (see kev_feed)"`
	KEVTargets          int      `json:"kev_targets" jsonschema:"targets whose CVE is in the KEV catalog"`
	Exposure            string   `json:"exposure" jsonschema:"host exposure: internet | dmz | lan | mgmt | unknown; unknown ranks like dmz"`
	MaxEPSS             *float64 `json:"max_epss,omitempty" jsonschema:"highest EPSS score (0..1, probability of exploitation in the next 30 days) among the targets; absent = no data"`
	EPSSDate            string   `json:"epss_date,omitempty" jsonschema:"date of the EPSS scores used"`
	KEVFeed             string   `json:"kev_feed" jsonschema:"off | ok | stale | unavailable: state of the KEV data"`
	KEVDate             string   `json:"kev_date,omitempty" jsonschema:"release date of the KEV catalog used"`
	EPSSFeed            string   `json:"epss_feed" jsonschema:"off | ok | stale | unavailable: state of the EPSS data"`
	ExposureSource      string   `json:"exposure_source" jsonschema:"file | stale | off: where exposure comes from; stale = from the file, but it is older than 30 days"`
	ExposureGenerated   string   `json:"exposure_generated,omitempty" jsonschema:"when the exposure file was generated"`
	Bucket              string   `json:"priority_bucket" jsonschema:"first ranking key: exposed+KEV (KEV on an internet/dmz/unknown host) | exposed+now (no KEV, exposed host, worst tier now) | internal+KEV (KEV on a lan/mgmt host) | other; in this order, all later keys only order inside a bucket"`
	WorstTier           string   `json:"worst_tier" jsonschema:"most urgent tier among the targets: now | soon | plan"`
	TierTargets         int      `json:"tier_targets" jsonschema:"targets (CVE/package pairs) in the worst tier"`
	RemoteUnauthTargets int      `json:"remote_unauth_targets" jsonschema:"targets in the worst tier (a subset of tier_targets) that are reachable remotely without login"`
	WorstSeverity       string   `json:"worst_severity"`
	FixClear            bool     `json:"fix_clear" jsonschema:"every target has one clear fixed version newer than installed"`
	Disruption          string   `json:"disruption" jsonschema:"none | restart_services | reboot"`
	CVECount            int      `json:"cve_count" jsonschema:"distinct CVE ids"`
	ContainerKernel     int      `json:"container_kernel_targets" jsonschema:"targets of kernel packages on a host that is a container: they have no effect there (the container runs the kernel of its host) and are left out of every other key"`
	ContainerType       string   `json:"container_type,omitempty" jsonschema:"container type the host reported (lxc, docker, ...); absent = not a container or not known to be one"`
	CreatedAt           string   `json:"created_at" jsonschema:"when the proposal was opened (older ranks first on a tie)"`

	bucket     int
	disruption int
	exposure   int
	epss       int // MaxEPSS rounded to 2 decimals, in hundredths
}

// Item is one proposal in order. Rank is 1-based among the open proposals of
// the caller's scope, or 0 for a proposal that is not ranked (not open); Keys
// is nil then.
type Item struct {
	store.Proposal
	Rank int
	Keys *Keys
	// OpenTotal is the number of ranked proposals in the caller's scope.
	OpenTotal int
	// Pending: an open proposal whose rank the background ranking has not
	// computed yet (Rank 0, Keys nil); it is listed after the ranked ones.
	Pending bool
}

var sevOrder = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

func sevRank(s string) int { return sevOrder[strings.ToUpper(s)] }

// Feed states of Signals.
const (
	FeedOff         = "off"         // not configured
	FeedOK          = "ok"          // data present and recent
	FeedStale       = "stale"       // data present but older than 3 x refresh (still used)
	FeedUnavailable = "unavailable" // configured, but no data has ever been loaded
)

// Exposure levels. Unknown is a host that is not in the exposure file (or no
// file): it ranks like dmz, so that a missing entry never hides exposure.
const (
	ExpInternet = "internet"
	ExpDMZ      = "dmz"
	ExpLAN      = "lan"
	ExpMgmt     = "mgmt"
	ExpUnknown  = "unknown"
)

func exposureRank(level string) int {
	switch level {
	case ExpInternet:
		return 0
	case ExpDMZ, ExpUnknown:
		return 1
	case ExpLAN:
		return 2
	case ExpMgmt:
		return 3
	}
	return 1 // anything else counts as unknown
}

// Signals is the outside data the ranking uses beyond the proposals. Its zero
// value means every feed and the exposure file are off. It holds data only for
// the CVEs and hosts that were asked for.
type Signals struct {
	KEV               map[string]bool // CVE (upper case) in the KEV catalog
	KEVState          string          // Feed*; "" = off
	KEVDate           string
	EPSS              map[string]float64 // CVE (upper case) -> score 0..1
	EPSSState         string
	EPSSDate          string
	Exposure          map[string]string // host (lower case) -> level; absent = unknown
	ExposureOn        bool
	ExposureGenerated string
	ExposureStale     bool // the file is older than its age limit; its levels are still used
	// Apt is what apt offers per host (exact host name as stored), for the fix certainty
	// and the disruption of kernel and obsolete packages. nil = not supplied.
	Apt map[string]*store.HostApt
	// Containers is the container type per host (exact host name as stored) of the hosts
	// that are containers; absent = not a container or not known to be one.
	Containers map[string]string
}

// ContainerLister is the optional part of a Lister that supplies
// Signals.Containers (the store has it).
type ContainerLister interface {
	HostVirtContainers(ctx context.Context, hosts []string) (map[string]string, error)
}

// AptLister is the optional part of a Lister that supplies Signals.Apt (the
// store has it). Without it the ranking judges the fixes by package name only.
type AptLister interface {
	HostApts(ctx context.Context, hosts []string) (map[string]*store.HostApt, error)
}

// Source supplies Signals for the CVE ids and host names of the proposals
// being ranked (a nil Source means Signals{}). Implementations must answer
// with one bounded lookup, not one per proposal.
type Source interface {
	Signals(ctx context.Context, cves, hosts []string) (Signals, error)
}

func feedState(s string) string {
	if s == "" {
		return FeedOff
	}
	return s
}

// KeysOf computes the ranking keys of a proposal.
func KeysOf(p store.Proposal, sig Signals) Keys {
	k := Keys{CreatedAt: p.CreatedAt,
		KEVFeed: feedState(sig.KEVState), KEVDate: sig.KEVDate, EPSSFeed: feedState(sig.EPSSState), EPSSDate: sig.EPSSDate,
		ExposureSource: "off", ExposureGenerated: sig.ExposureGenerated}
	if sig.ExposureOn {
		k.ExposureSource = "file"
		if sig.ExposureStale {
			k.ExposureSource = "stale"
		}
	}
	k.Exposure = ExpUnknown
	if l, ok := sig.Exposure[strings.ToLower(p.Host)]; ok && sig.ExposureOn {
		k.Exposure = l
	}
	k.exposure = exposureRank(k.Exposure)
	maxEPSS, haveEPSS := 0.0, false
	apt := sig.Apt[p.Host]
	k.ContainerType = sig.Containers[p.Host]
	cves, seenPkg := map[string]bool{}, map[string]bool{}
	var pkgs []string
	worstSev := ""
	counted := 0
	for _, t := range p.Targets {
		// Kernel packages of a container are patched on the host, not here: they
		// count for no key (only a positive container report does this).
		if k.ContainerType != "" && store.IsContainerNoEffectPackage(t.Pkg) {
			k.ContainerKernel++
			continue
		}
		counted++
		if tr := t.Priority(); k.WorstTier == "" || store.TierRank(tr) < store.TierRank(k.WorstTier) {
			k.WorstTier = tr
		}
	}
	k.FixClear = counted > 0
	for _, t := range p.Targets {
		if k.ContainerType != "" && store.IsContainerNoEffectPackage(t.Pkg) {
			continue
		}
		cves[t.VulnID] = true
		id := strings.ToUpper(t.VulnID)
		if sig.KEV[id] {
			k.KEVTargets++
		}
		if e, ok := sig.EPSS[id]; ok {
			if !haveEPSS || e > maxEPSS {
				maxEPSS, haveEPSS = e, true
			}
		}
		if t.Priority() == k.WorstTier {
			k.TierTargets++
		}
		if t.RemoteUnauth && t.Priority() == k.WorstTier {
			k.RemoteUnauthTargets++
		}
		if worstSev == "" || sevRank(t.Severity) > sevRank(worstSev) {
			worstSev = t.Severity
		}
		v, note := fixplan.ChooseTargetForTarget(apt, t)
		if t.FixedVersion == "" || v == "" || note != "" {
			k.FixClear = false
		}
		act := fixplan.ActionUpgrade
		if v != "" && t.Pkg != "" {
			as := fixplan.AssessFor(t, t.Pkg, t.Installed, v, apt)
			act = as.Action
			if !as.Clear {
				k.FixClear = false
			}
		}
		// a package that is to be removed (obsolete) causes no follow-up of an upgrade
		if t.Pkg != "" && t.FixedVersion != "" && act != fixplan.ActionRemove && !seenPkg[t.Pkg] {
			seenPkg[t.Pkg] = true
			pkgs = append(pkgs, t.Pkg)
		}
	}
	k.KEV = k.KEVTargets > 0
	k.bucket = bucketOf(k)
	k.Bucket = bucketNames[k.bucket]
	if haveEPSS {
		v := maxEPSS
		k.MaxEPSS = &v
		k.epss = int(math.Round(maxEPSS * 100))
	}
	k.WorstSeverity = strings.ToUpper(worstSev)
	if sevRank(k.WorstSeverity) == 0 {
		k.WorstSeverity = "UNKNOWN"
	}
	k.CVECount = len(cves)
	k.disruption = fixplan.Disruption(pkgs)
	k.Disruption = [...]string{"none", "restart_services", "reboot"}[k.disruption]
	return k
}

var bucketNames = [...]string{"exposed+KEV", "exposed+now", "internal+KEV", "other"}

// bucketOf is the first ranking key (see the package comment). Unknown
// exposure counts as exposed.
func bucketOf(k Keys) int {
	exposed := k.exposure <= exposureRank(ExpDMZ)
	switch {
	case k.KEV && exposed:
		return 0
	case exposed && k.WorstTier == store.TierNow:
		return 1
	case k.KEV:
		return 2
	}
	return 3
}

type ranked struct {
	p store.Proposal
	k Keys
}

// compare orders two proposals: negative if a ranks before b.
func compare(a, b ranked) int {
	return cmp.Or(
		cmp.Compare(a.k.bucket, b.k.bucket),
		boolFirst(a.k.KEV, b.k.KEV),
		cmp.Compare(b.k.KEVTargets, a.k.KEVTargets),
		cmp.Compare(store.TierRank(a.k.WorstTier), store.TierRank(b.k.WorstTier)),
		cmp.Compare(a.k.exposure, b.k.exposure),
		cmp.Compare(b.k.TierTargets, a.k.TierTargets),
		cmp.Compare(b.k.RemoteUnauthTargets, a.k.RemoteUnauthTargets),
		cmp.Compare(b.k.epss, a.k.epss),
		cmp.Compare(sevRank(b.k.WorstSeverity), sevRank(a.k.WorstSeverity)),
		boolFirst(a.k.FixClear, b.k.FixClear),
		cmp.Compare(a.k.disruption, b.k.disruption),
		cmp.Compare(b.k.CVECount, a.k.CVECount),
		cmp.Compare(a.p.CreatedAt, b.p.CreatedAt),
		cmp.Compare(a.p.ID, b.p.ID),
	)
}

func boolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// Sort ranks the open proposals of ps (others are dropped) and returns them
// best first with Rank and Keys set.
func Sort(ps []store.Proposal, sig Signals) []Item {
	rs := make([]ranked, 0, len(ps))
	for _, p := range ps {
		if p.State == store.StateOpen {
			rs = append(rs, ranked{p, KeysOf(p, sig)})
		}
	}
	slices.SortFunc(rs, compare)
	out := make([]Item, len(rs))
	for i, r := range rs {
		k := r.k
		out[i] = Item{Proposal: r.p, Rank: i + 1, Keys: &k, OpenTotal: len(rs)}
	}
	return out
}

// Lister is the part of the store that the ranking needs.
type Lister interface {
	ListOpenProposalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Proposal, error)
	ListNonOpenProposalsPageScoped(ctx context.Context, sc store.Scope, limit, offset int) ([]store.Proposal, int, error)
}

// signalsOf asks src once for the CVEs and hosts of the open proposals.
func signalsOf(ctx context.Context, l any, src Source, open []store.Proposal) (Signals, error) {
	cves, hosts := map[string]bool{}, map[string]bool{}
	for _, p := range open {
		hosts[strings.ToLower(p.Host)] = true
		for _, t := range p.Targets {
			cves[strings.ToUpper(t.VulnID)] = true
		}
	}
	var sig Signals
	if src != nil {
		var err error
		if sig, err = src.Signals(ctx, sortedKeys(cves), sortedKeys(hosts)); err != nil {
			return Signals{}, err
		}
	}
	if cl, ok := l.(ContainerLister); ok && len(open) > 0 {
		names := map[string]bool{}
		for _, p := range open {
			names[p.Host] = true
		}
		cs, err := cl.HostVirtContainers(ctx, sortedKeys(names))
		if err != nil {
			return Signals{}, err
		}
		sig.Containers = make(map[string]string, len(cs))
		for h, v := range cs {
			sig.Containers[h] = v
		}
	}
	if al, ok := l.(AptLister); ok && len(open) > 0 {
		names := map[string]bool{}
		for _, p := range open {
			names[p.Host] = true
		}
		apts, err := al.HostApts(ctx, sortedKeys(names))
		if err != nil {
			return Signals{}, err
		}
		sig.Apt = make(map[string]*store.HostApt, len(apts))
		for h, a := range apts {
			sig.Apt[h] = a
		}
	}
	return sig, nil
}

// FixData is the host data (apt candidates, container type) the one-line fix
// summary needs, per host (the exact host name as stored: host names differ by case).
type FixData map[string]fixplan.Opts

// FixDataOf loads the FixData of the hosts of ps with one lookup per kind
// (HostApts, HostVirtContainers), however many proposals there are. l is the
// store; a store without them, or a lookup error, gives nil: Summary then
// falls back to the plain "upgrade ..." text.
func FixDataOf(ctx context.Context, l any, ps []store.Proposal) FixData {
	names := map[string]bool{}
	for _, p := range ps {
		names[p.Host] = true
	}
	al, aok := l.(AptLister)
	cl, cok := l.(ContainerLister)
	if len(names) == 0 || !aok && !cok {
		return nil
	}
	hosts := sortedKeys(names)
	out := FixData{}
	for _, h := range hosts {
		out[h] = fixplan.Opts{}
	}
	if aok {
		apts, err := al.HostApts(ctx, hosts)
		if err != nil {
			return nil
		}
		for h, a := range apts {
			o := out[h]
			o.Apt = a
			out[h] = o
		}
	}
	if cok {
		cs, err := cl.HostVirtContainers(ctx, hosts)
		if err != nil {
			return nil
		}
		for h, v := range cs {
			o := out[h]
			o.Container = v
			out[h] = o
		}
	}
	return out
}

// Summary is the one-line fix summary of p, derived like its plan page
// (fixplan.SummaryWith); a host without data gets the plain text.
func (d FixData) Summary(p store.Proposal) string {
	if o, ok := d[p.Host]; ok {
		return fixplan.SummaryWith(p.Targets, &o)
	}
	return fixplan.Summary(p.Targets)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Page returns the window [offset, offset+limit) of the proposal order and the
// total number of proposals in it. With includeAll false only open proposals
// are listed, ranked. With includeAll true the ranked open ones come first,
// then every other proposal newest first (Rank 0, Keys nil).
//
// bg is the background ranking of the server (see List); nil = rank now if needed.
func Page(ctx context.Context, l Lister, src Source, bg *Refresher, sc store.Scope, includeAll bool, limit, offset int) (items []Item, total int, err error) {
	if rs, ok := l.(RankStore); ok { // the store keeps the ranks: SQL order, only the window is decoded
		return pageStored(ctx, rs, src, bg, sc, includeAll, limit, offset)
	}
	open, err := l.ListOpenProposalsScoped(ctx, sc, MaxOpen)
	if err != nil {
		return nil, 0, err
	}
	sig, err := signalsOf(ctx, l, src, open)
	if err != nil {
		return nil, 0, err
	}
	all := Sort(open, sig)
	total = len(all)
	offset = max(offset, 0)
	if offset < len(all) {
		items = all[offset:min(len(all), offset+limit)]
	}
	if !includeAll {
		return items, total, nil
	}
	rest, n, err := l.ListNonOpenProposalsPageScoped(ctx, sc, max(limit-len(items), 0), max(offset-len(all), 0))
	if err != nil {
		return nil, 0, err
	}
	for _, p := range rest {
		items = append(items, Item{Proposal: p, OpenTotal: len(all)})
	}
	return items, total + n, nil
}

// Of returns the ranked item of one proposal (Rank 0 and no keys if it is not
// open or fell outside the MaxOpen bound, or Pending with a background bg).
func Of(ctx context.Context, l Lister, src Source, bg *Refresher, sc store.Scope, p store.Proposal) (Item, error) {
	if rs, ok := l.(RankStore); ok {
		return ofStored(ctx, rs, src, bg, sc, p)
	}
	open, err := l.ListOpenProposalsScoped(ctx, sc, MaxOpen)
	if err != nil {
		return Item{}, err
	}
	sig, err := signalsOf(ctx, l, src, open)
	if err != nil {
		return Item{}, err
	}
	all := Sort(open, sig)
	if p.State == store.StateOpen {
		for _, it := range all {
			if it.ID == p.ID {
				return it, nil
			}
		}
	}
	return Item{Proposal: p, OpenTotal: len(all)}, nil
}

// Reason is the one-line human text of the keys that placed the item.
func (it Item) Reason() string {
	if it.Keys == nil {
		if it.Pending {
			return "ranking pending: the background ranking has not computed the rank of this proposal yet; it is listed after the ranked ones until then"
		}
		if it.State == store.StateOpen {
			return fmt.Sprintf("not ranked: more than %d open proposals, this one is outside the ranked bound and is not listed by list_proposals", MaxOpen)
		}
		return fmt.Sprintf("not ranked: only open proposals are ranked (state %s); listed after the open ones, newest first", it.State)
	}
	k := it.Keys
	fix := "fixed versions clear"
	if !k.FixClear {
		fix = "fixed versions unclear (check manually)"
	}
	dis := map[string]string{"none": "no reboot needed", "restart_services": "restart services needed", "reboot": "reboot needed"}[k.Disruption]
	tier := "no tier"
	if k.WorstTier != "" {
		tier = "tier " + k.WorstTier
	}
	date := k.CreatedAt
	if len(date) > 10 {
		date = date[:10]
	}
	reason := fmt.Sprintf("rank %d of %d: %s, %s (%s, %d of them remote without auth), %s, %s, %s, worst %s, %s, %s, %s, open since %s",
		it.Rank, it.OpenTotal, k.Bucket, tier, plural(k.TierTargets, "target"), k.RemoteUnauthTargets, kevText(k), exposureText(k), epssText(k),
		k.WorstSeverity, fix, dis, plural(k.CVECount, "CVE"), date)
	if k.ContainerKernel > 0 {
		reason += fmt.Sprintf("; host is a container (%s): %s of kernel packages have no effect here (the container runs the kernel of its host, patch that) and are not counted above",
			k.ContainerType, plural(k.ContainerKernel, "target"))
		if k.WorstTier == "" {
			reason += "; nothing else to fix on this host, so it ranks last"
		}
	}
	return reason
}

// Chips is the short plain-word form of Reason: one phrase per key, for the
// reason chips on the proposal page. A proposal without keys gets one phrase
// that says why it is not ranked.
func (it Item) Chips() []string {
	k := it.Keys
	if k == nil {
		if it.Pending {
			return []string{"Ranking pending: the background ranking has not computed this rank yet"}
		}
		if it.State == store.StateOpen {
			return []string{"Not ranked: outside the ranked bound"}
		}
		return []string{"Not ranked: only open proposals are ranked"}
	}
	c := []string{fmt.Sprintf("Rank %d of %d", it.Rank, it.OpenTotal)}
	switch {
	case k.KEV:
		c = append(c, "Known exploited (KEV)")
	case k.KEVFeed == FeedOff || k.KEVFeed == FeedUnavailable:
		c = append(c, "KEV data not available")
	}
	if k.Exposure == ExpUnknown {
		c = append(c, "Exposure unknown (treated as dmz)")
	} else {
		c = append(c, "Exposure: "+k.Exposure)
	}
	if k.MaxEPSS != nil {
		c = append(c, fmt.Sprintf("EPSS %.2f", float64(k.epss)/100))
	}
	if k.WorstTier != "" {
		c = append(c, "Tier "+k.WorstTier+" ("+plural(k.TierTargets, "target")+")")
	}
	if k.RemoteUnauthTargets > 0 {
		c = append(c, plural(k.RemoteUnauthTargets, "target")+" remote without login")
	}
	c = append(c, "Worst severity "+k.WorstSeverity)
	if !k.FixClear {
		c = append(c, "Fixed versions unclear: check by hand")
	}
	switch k.Disruption {
	case "reboot":
		c = append(c, "Reboot needed")
	case "restart_services":
		c = append(c, "Service restart needed")
	case "none":
		c = append(c, "No reboot needed")
	}
	if k.ContainerKernel > 0 {
		c = append(c, "Container: kernel packages have no effect here")
	}
	return c
}

func kevText(k *Keys) string {
	switch {
	case k.KEV:
		return "KEV listed (" + plural(k.KEVTargets, "target") + ")" + staleNote(k.KEVFeed)
	case k.KEVFeed == FeedOff:
		return "KEV feed off"
	case k.KEVFeed == FeedUnavailable:
		return "KEV feed has no data"
	}
	return "not in KEV" + staleNote(k.KEVFeed)
}

func epssText(k *Keys) string {
	switch {
	case k.MaxEPSS != nil:
		return fmt.Sprintf("EPSS %.2f%s", float64(k.epss)/100, staleNote(k.EPSSFeed))
	case k.EPSSFeed == FeedOff:
		return "EPSS feed off"
	}
	return "no EPSS data"
}

func exposureText(k *Keys) string {
	if k.Exposure == ExpUnknown {
		if k.ExposureSource == "off" {
			return "exposure unknown (exposure file off, ranked as dmz)"
		}
		return "exposure unknown (ranked as dmz)" + exposureStaleNote(k)
	}
	return "exposure " + k.Exposure + exposureStaleNote(k)
}

func exposureStaleNote(k *Keys) string {
	if k.ExposureSource == "stale" {
		return " [exposure file stale]"
	}
	return ""
}

func staleNote(feed string) string {
	if feed == FeedStale {
		return " [data stale]"
	}
	return ""
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
