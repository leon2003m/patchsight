package mcpapi

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"patchsight/internal/fixplan"
	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// list_fix_actions: one row is one thing to do on one host. The findings behind it
// are the "open, fix available" list of /vulns (same store code), the bucket is the
// funnel of /vulns, the action of a package row is fixplan's (the same code as the
// fix of a proposal).

// Values of the location of an action.
const (
	LocHostPackage = "host_package"
	// LocHostLanguage is a package of a language ecosystem (pypi, npm, composer, ...) found on a
	// host. No apt action exists: a person or the owner of the application updates it.
	LocHostLanguage = "host_language_package"
	LocContainer    = "container"
)

// ActionManual is the action of a LocHostLanguage row: update the package by hand (pip, npm, composer).
const ActionManual = "manual_update"

// Values of the bucket of an action: the boxes at the top of /vulns.
const (
	BucketDoNow      = "do_now"     // "Package updates to install now" or "Image updates to install now": the update fixes an act-now issue (tier now, KEV, high EPSS)
	BucketMatters    = "matters"    // not do_now, and a CRITICAL, HIGH or UNKNOWN severity finding
	BucketBackground = "background" // everything else
)

const (
	// MaxFixLimit and DefaultFixLimit are the page size bounds of list_fix_actions.
	MaxFixLimit     = 200
	DefaultFixLimit = 50
	// maxFixCVEs caps the CVE ids of one action; cves_total is exact.
	maxFixCVEs = 20
)

const containerNote = "A pull only helps if the image was rebuilt upstream with the fixes. PatchSight does not know whether a newer image exists: check the registry before you pull. After a pull, recreate the container; PatchSight checks the result on the next scan."

type listFixActionsIn struct {
	Tier     []string `json:"tier,omitempty"`
	Bucket   []string `json:"bucket,omitempty"`
	Host     string   `json:"host,omitempty"`
	Location string   `json:"location,omitempty"`
	Limit    int      `json:"limit,omitempty"`
	Cursor   string   `json:"cursor,omitempty"`
}

// FixAction is one thing to do on one host.
type FixAction struct {
	ActionID  string `json:"action_id" jsonschema:"stable id: a digest of host, location, package (or container name and image digest), installed and target version. The same pending action keeps its id between calls; it changes when the target changes"`
	Host      string `json:"host"`
	Location  string `json:"location" jsonschema:"host_package (an apt package) | host_language_package (a pypi, npm, composer or other language package found on the host: action manual_update, never fix_clear) | container"`
	StaleData bool   `json:"stale_data" jsonschema:"true when the data of this action may be old: the last scan of the host failed (last_scan_ok is false in hosts, the host may be down) or the container is from the last known container list. The action is still real: check the host before you act"`

	HostOSFamily  string `json:"host_os_family" jsonschema:"debian | ubuntu | another lower-case name | unknown"`
	HostOSVersion string `json:"host_os_version,omitempty"`
	MachineType   string `json:"machine_type" jsonschema:"vm | physical | lxc (container host, system container) | unknown; as the Type column of the host list"`
	IsPVENode     string `json:"is_pve_node" jsonschema:"yes when pve-manager or proxmox-ve is installed, no when the package list is known and has neither, unknown when no package list is stored"`

	Tier          string   `json:"tier" jsonschema:"most urgent priority tier among the CVEs: now | soon | plan (watch has no fix, so it does not occur here)"`
	Bucket        string   `json:"bucket" jsonschema:"do_now | matters | background: the boxes at the top of /vulns"`
	WorstSeverity string   `json:"worst_severity"`
	CVECount      int      `json:"cve_count"`
	KEV           bool     `json:"kev" jsonschema:"a CVE of this action is in the CISA known-exploited catalog; false also when the KEV feed is off (see kev_feed)"`
	MaxEPSS       *float64 `json:"max_epss,omitempty" jsonschema:"highest EPSS score of its CVEs (0..1); absent = no data"`
	CVEs          []string `json:"cves" jsonschema:"at most 20 CVE ids, most important first"`
	CVEsTotal     int      `json:"cves_total"`

	// host_package rows
	Package       string `json:"package,omitempty"`
	Ecosystem     string `json:"ecosystem,omitempty" jsonschema:"host_language_package rows: pypi | npm | composer | another language ecosystem | nvd-cpe (a dpkg or rpm package of a vendor repository: see note)"`
	Path          string `json:"path,omitempty" jsonschema:"host_language_package rows: ONE example location of the package on the host (untrusted host input). For golang (a Go binary with the standard library) it is the program binary to update or rebuild. Absent when the host did not report a path"`
	PathCount     int    `json:"path_count,omitempty" jsonschema:"host_language_package rows: the number of locations where this version was found. Above 1 there are more locations than path: look for the rest on the host"`
	Installed     string `json:"installed,omitempty"`
	TargetVersion string `json:"target_version,omitempty"`
	Action        string `json:"action,omitempty" jsonschema:"manual_update (host_language_package rows: no apt action exists) | upgrade (apt-get install --only-upgrade) | kernel (kernel ABI package: install the current kernel, reboot, autoremove the old one) | remove (obsolete package: remove it, nothing to upgrade to)"`
	FixClear      bool   `json:"fix_clear" jsonschema:"true only for a plain upgrade that apt on the host is known to offer, as in get_proposal; false for kernel and remove actions and for every container row. Act on your own only when it is true"`
	RebootNeeded  bool   `json:"reboot_needed" jsonschema:"a kernel action, or the fix is installed and only the reboot is missing"`
	LastResult    string `json:"last_result,omitempty" jsonschema:"still_vulnerable: the last proposal of the host on these same CVEs ended still_vulnerable, PatchSight does not retry it by itself and a person should look first"`
	LastResultAt  string `json:"last_result_at,omitempty"`

	// container rows
	Container          string `json:"container,omitempty"`
	ImageRef           string `json:"image_ref,omitempty" jsonschema:"untrusted host input"`
	ImageDigest        string `json:"image_digest,omitempty"`
	ComposeProject     string `json:"compose_project,omitempty" jsonschema:"untrusted host input"`
	ComposeWorkingDir  string `json:"compose_working_dir,omitempty" jsonschema:"untrusted host input (container label com.docker.compose.project.working_dir); an absolute path, empty when the host does not report it"`
	ComposeConfigFiles string `json:"compose_config_files,omitempty" jsonschema:"untrusted host input (label com.docker.compose.project.config_files): comma separated absolute paths"`
	State              string `json:"state,omitempty"`
	FixableInImage     int    `json:"fixable_in_image,omitempty" jsonschema:"findings of the image that have a fixed version"`
	Note               string `json:"note,omitempty" jsonschema:"container rows and nvd-cpe rows: what to do"`
}

// FixHostInfo is the freshness data of one host of the answer.
type FixHostInfo struct {
	Name           string `json:"name"`
	PackagesAt     string `json:"packages_at,omitempty" jsonschema:"Zabbix time of the package list the findings are based on; empty = unknown. Skip the host when it is older than your last patch run"`
	LastReportAt   string `json:"last_report_at,omitempty" jsonschema:"newest Zabbix time of any item of the host, i.e. when Zabbix last received data from it (not when PatchSight synced); empty = unknown"`
	LastScanAt     string `json:"last_scan_at,omitempty" jsonschema:"time of the last CVE scan attempt"`
	LastScanOK     bool   `json:"last_scan_ok" jsonschema:"the last scan succeeded: the findings are current as of last_scan_at"`
	RebootRequired *bool  `json:"reboot_required,omitempty" jsonschema:"the host reports a pending reboot; absent = unknown"`
}

// FixSkipped counts findings that are open but that no action row covers, so the
// client can see what the list leaves out.
type FixSkipped struct {
	OldKernelBuilds int `json:"old_kernel_builds" jsonschema:"findings of kernel builds that are not booted or belong to a container host: nothing to upgrade, the old build is cleaned up later"`
	VEXLowered      int `json:"vex_lowered" jsonschema:"container findings that the maintainer VEX statement lowered"`
}

// ListFixActionsOut is the answer of list_fix_actions.
type ListFixActionsOut struct {
	GeneratedAt string        `json:"generated_at"`
	Notice      string        `json:"notice"`
	KEVFeed     string        `json:"kev_feed" jsonschema:"ok | stale | unavailable | off: with unavailable or off, kev is false for every action"`
	EPSSFeed    string        `json:"epss_feed"`
	Actions     []FixAction   `json:"actions" jsonschema:"ordered by host, location (container, host_language_package, host_package), then package or container name"`
	Hosts       []FixHostInfo `json:"hosts" jsonschema:"freshness data of the hosts of these actions"`
	Total       int           `json:"total" jsonschema:"all actions that match the filters"`
	Limit       int           `json:"limit"`
	NextCursor  string        `json:"next_cursor,omitempty" jsonschema:"pass it as cursor to get the next page; absent on the last page"`
	Skipped     FixSkipped    `json:"skipped"`
	ParkedHosts int           `json:"parked_hosts" jsonschema:"hosts an admin parked (off on purpose): they have no rows here; list_hosts names them"`
}

type fixCursor struct {
	Host string `json:"Host"`
	Loc  string `json:"Loc"`
	Name string `json:"Name"`
}

func encodeFixCursor(c fixCursor) string {
	b, err := json.Marshal(c)
	if err != nil {
		return "" // cannot happen for a plain struct of strings: no cursor, the listing just ends
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeFixCursor(s string) (fixCursor, error) {
	var c fixCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(s) > maxCursorBytes || json.Unmarshal(b, &c) != nil || (c.Loc != LocContainer && c.Loc != LocHostPackage && c.Loc != LocHostLanguage) {
		return c, errors.New("invalid cursor")
	}
	return c, nil
}

func (c fixCursor) before(host, loc, name string) bool { // c < (host, loc, name)
	if x := strings.Compare(c.Host, host); x != 0 {
		return x < 0
	}
	if x := strings.Compare(c.Loc, loc); x != 0 {
		return x < 0
	}
	return strings.Compare(c.Name, name) < 0
}

// fixAcc collects the findings of one action row.
type fixAcc struct {
	host, loc, name string // name: package or container name
	fs              []*store.ListedFinding
	targets         []store.ProposalTarget // package rows: input of fixplan
}

func osFamily(h *store.FixHost) string {
	if h == nil {
		return "unknown"
	}
	if h.OSID != "" {
		return h.OSID
	}
	return fieldFamily(h.OSPretty)
}

func fieldFamily(pretty string) string {
	for _, w := range strings.FieldsFunc(pretty, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		return strings.ToLower(w)
	}
	return "unknown"
}

func actionID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(h[:16])
}

func (s *server) listFixActions(c Caller) func(context.Context, *mcp.CallToolRequest, listFixActionsIn) (*mcp.CallToolResult, ListFixActionsOut, error) {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in listFixActionsIn) (*mcp.CallToolResult, ListFixActionsOut, error) {
		const op = "list_fix_actions"
		var zero ListFixActionsOut
		tiers, buckets := map[string]bool{}, map[string]bool{}
		for _, t := range in.Tier {
			if !slices.Contains(store.Tiers, t) {
				return nil, zero, errors.New("tier must be now, soon, plan or watch")
			}
			tiers[t] = true
		}
		for _, b := range in.Bucket {
			if !slices.Contains([]string{BucketDoNow, BucketMatters, BucketBackground}, b) {
				return nil, zero, errors.New("bucket must be do_now, matters or background")
			}
			buckets[b] = true
		}
		if len(buckets) == 0 {
			buckets[BucketDoNow], buckets[BucketMatters] = true, true
		}
		q := store.FixCandidatesQuery{Host: in.Host}
		switch in.Location {
		case "":
		case LocHostPackage:
			q.Location = store.LocHost
		case LocContainer:
			q.Location = store.LocContainer
		default:
			return nil, zero, errors.New("location must be host_package or container")
		}
		if len(in.Host) > 253 || strings.ContainsFunc(in.Host, unicode.IsControl) {
			return nil, zero, errors.New("invalid host")
		}
		limit := in.Limit
		if limit <= 0 {
			limit = DefaultFixLimit
		}
		limit = min(limit, MaxFixLimit)
		var after *fixCursor
		if in.Cursor != "" {
			cur, err := decodeFixCursor(in.Cursor)
			if err != nil {
				return nil, zero, err
			}
			after = &cur
		}
		snap, err := s.fixSnapshot(ctx, c, q)
		if errors.Is(err, store.ErrFixTooLarge) { // a clear answer, not "internal error": the client can ask for one host
			s.o.Log.Warn("mcp: "+op, "user", c.Name, "err", err)
			return nil, zero, errors.New("too many open findings for one answer: pass host (one host at a time) or location to narrow it")
		}
		if err != nil {
			return nil, zero, s.internal(op, c, err)
		}
		// Read on each call: a park takes effect at once, also on a cached snapshot.
		parks, err := s.o.Store.ParkedHostsScoped(ctx, c.Scope)
		if err != nil {
			return nil, zero, s.internal(op, c, err)
		}
		page, err := s.fixPage(ctx, snap, parkedNames(parks), buckets, tiers, limit, after)
		if errors.Is(err, store.ErrFixTooLarge) {
			return nil, zero, errors.New("too many open findings for one answer: pass host (one host at a time) or location to narrow it")
		}
		if err != nil {
			return nil, zero, s.internal(op, c, err)
		}
		page.ParkedHosts = len(parks)
		return nil, page, nil
	}
}

// parkedNames is the set of the names of the parked hosts.
func parkedNames(parks []store.ParkedHost) map[string]bool {
	out := make(map[string]bool, len(parks))
	for _, p := range parks {
		out[p.Name] = true
	}
	return out
}

// fixBuckets and fixTierNames index the counts of a host.
var (
	fixBuckets   = [3]string{BucketDoNow, BucketMatters, BucketBackground}
	fixTierNames = [3]string{"now", "soon", "plan"}
)

// fixNoTier is the tier rank of a row without a finding (after plan; "watch" never occurs here: it has no fix).
const fixNoTier = 3

func fixBucketIdx(b string) int {
	switch b {
	case BucketDoNow:
		return 0
	case BucketMatters:
		return 1
	}
	return 2
}

// count is the number of actions of the host that pass the filters.
func (h *fixHostState) count(buckets, tiers map[string]bool) int {
	n := 0
	for b := range h.n {
		if !buckets[fixBuckets[b]] {
			continue
		}
		for t := range h.n[b] {
			if len(tiers) == 0 || tiers[fixTierNames[t]] {
				n += int(h.n[b][t])
			}
		}
	}
	return n
}

// fixPage cuts the page that the filters and the cursor name. The snapshot only
// knows how many actions each host has; the rows of a page are built again, for the
// few hosts that the page reaches (a host at a time costs a one-host call).
func (s *server) fixPage(ctx context.Context, snap *fixSnap, parked, buckets, tiers map[string]bool, limit int, after *fixCursor) (ListFixActionsOut, error) {
	out := ListFixActionsOut{GeneratedAt: snap.generated, Notice: untrustedNote + " Compose labels, image references and project names are host input.",
		KEVFeed: snap.kev, EPSSFeed: snap.epss, Actions: []FixAction{}, Hosts: []FixHostInfo{}, Limit: limit, Skipped: snap.skipped}
	for _, h := range snap.names {
		if !parked[h] {
			out.Total += snap.hosts[h].count(buckets, tiers)
		}
	}
	start := 0
	if after != nil {
		start = sort.SearchStrings(snap.names, after.Host) // the hosts from the cursor on
	}
	var got []FixAction
	for i, chunk := start, 4; i < len(snap.names) && len(got) <= limit; chunk = min(chunk*2, 16) {
		var hs []string
		for ; i < len(snap.names) && len(hs) < chunk; i++ {
			if !parked[snap.names[i]] && snap.hosts[snap.names[i]].count(buckets, tiers) > 0 {
				hs = append(hs, snap.names[i])
			}
		}
		if len(hs) == 0 {
			break
		}
		rows, err := s.fixRowsOf(ctx, snap, hs)
		if err != nil {
			return out, err
		}
		for j := range rows {
			r := &rows[j]
			if !buckets[r.Bucket] || (len(tiers) > 0 && !tiers[r.Tier]) {
				continue
			}
			if after != nil && !after.before(r.Host, r.Location, rowNameP(r)) {
				continue
			}
			got = append(got, *r)
		}
	}
	if len(got) > limit {
		got = got[:limit]
		last := &got[limit-1]
		out.NextCursor = encodeFixCursor(fixCursor{Host: last.Host, Loc: last.Location, Name: rowNameP(last)})
	}
	out.Actions = append(out.Actions, got...)
	seen := map[string]bool{}
	for i := range got {
		h := got[i].Host
		if seen[h] {
			continue
		}
		seen[h] = true
		if st := snap.hosts[h]; st != nil && st.hasInfo {
			out.Hosts = append(out.Hosts, st.info)
		}
	}
	return out, nil
}

func orOff(s string) string {
	if s == "" {
		return proprank.FeedOff
	}
	return s
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func rowNameP(r *FixAction) string {
	if r.Location == LocContainer {
		return r.Container
	}
	if r.Location == LocHostLanguage {
		return r.Package + "\x1f" + r.Ecosystem + "\x1f" + r.Installed // one row per version found
	}
	return r.Package
}

// groupFixFindings folds the open findings into one accumulator per action row:
// per (host, binary package) for host findings, per (host, container) for images.
func (s *server) groupFixFindings(cand store.FixCandidates, sk *FixSkipped) []*fixAcc {
	byKey := map[[3]string]*fixAcc{}
	var order []*fixAcc
	get := func(host, loc, name string) *fixAcc {
		k := [3]string{host, loc, name}
		a := byKey[k]
		if a == nil {
			a = &fixAcc{host: host, loc: loc, name: name}
			byKey[k] = a
			order = append(order, a)
		}
		return a
	}
	for i := range cand.Findings {
		l := &cand.Findings[i] // the accumulators point into the list: no copy of the finding
		if l.Container != "" {
			if l.Vex != nil && l.Vex.Lowered {
				sk.VEXLowered++
				continue
			}
			if store.IsContainerNoEffectPackage(l.Pkg) {
				continue // a kernel package of an image: the host's kernel runs, the image has none
			}
			a := get(l.Host, LocContainer, l.Container)
			a.fs = append(a.fs, l)
			continue
		}
		if l.Ecosystem != "" && l.Ecosystem != store.EcoDeb {
			// one row per package and installed version, as the funnel counts its units
			a := get(l.Host, LocHostLanguage, l.Ecosystem+"\x1f"+l.Pkg+"\x1f"+l.Installed)
			a.fs = append(a.fs, l)
			continue
		}
		if l.KernelInactive || l.KernelContainer {
			sk.OldKernelBuilds++
			continue
		}
		bins := l.Binaries
		if len(bins) == 0 {
			bins = []string{l.Pkg}
		}
		for _, b := range bins {
			a := get(l.Host, LocHostPackage, b)
			a.fs = append(a.fs, l)
			inst := l.Installed
			if v, ok := cand.PkgVersions[[2]string{l.Host, b}]; ok {
				inst = v
			}
			a.targets = append(a.targets, store.ProposalTarget{VulnID: l.VulnID, Pkg: b, Installed: inst, FixedVersion: l.FixedVersion, Severity: l.Severity,
				AttackVector: l.AttackVector, PrivRequired: l.PrivRequired, UserInteraction: l.UserInteraction, Impact: l.Impact, RemoteUnauth: l.RemoteUnauth,
				FixInferred: cand.Inferred[[2]string{l.Host, b}]})
		}
	}
	return order
}

// rowFacts are the numbers every row carries, from its findings.
func rowFacts(fs []*store.ListedFinding, sig proprank.Signals, unitDoNow func(*store.ListedFinding) bool) (tier, bucket, worst string, cves []string, kev bool, epss *float64) {
	var a factAcc
	for _, l := range fs {
		a.add(l.VulnID, l.Severity, store.TierRank(l.Priority()), unitDoNow != nil && unitDoNow(l))
	}
	return a.finish(sig)
}

// factAcc folds the findings of one action row into the numbers of the row.
type factAcc struct {
	ids             []idRank       // CVE id -> best (lowest) rank of tier then severity
	idx             map[string]int // index of ids by id, once there are many
	tierRank, sevRk int
	matters, doNow  bool
	n               int
}

func (a *factAcc) add(vulnID, severity string, tier int, doNow bool) {
	if a.n == 0 {
		a.tierRank, a.sevRk = fixNoTier, len(sevOrder)
	}
	a.n++
	sev := strings.ToUpper(severity)
	a.tierRank = min(a.tierRank, tier)
	a.sevRk = min(a.sevRk, sevRank(sev))
	switch sev {
	case "CRITICAL", "HIGH", "UNKNOWN", "":
		a.matters = true
	}
	a.doNow = a.doNow || doNow
	id := strings.ToUpper(vulnID)
	r := tier*10 + sevRank(sev)
	i := -1
	if a.idx != nil {
		if j, ok := a.idx[id]; ok {
			i = j
		}
	} else {
		for j := range a.ids {
			if a.ids[j].id == id {
				i = j
				break
			}
		}
	}
	switch {
	case i >= 0:
		a.ids[i].rank = min(a.ids[i].rank, r)
	default:
		a.ids = append(a.ids, idRank{id, r})
		if a.idx != nil {
			a.idx[id] = len(a.ids) - 1
		} else if len(a.ids) > 16 { // many ids: index them
			a.idx = make(map[string]int, 64)
			for j := range a.ids {
				a.idx[a.ids[j].id] = j
			}
		}
	}
}

type idRank struct {
	id   string
	rank int
}

// finish returns the numbers of the row; the CVE ids are all of them, most
// important first. With no finding added it returns what an empty list gives.
func (a *factAcc) finish(sig proprank.Signals) (tier, bucket, worst string, cves []string, kev bool, epss *float64) {
	ids, tierRank, sevRk, matters, doNow := a.ids, a.tierRank, a.sevRk, a.matters, a.doNow
	if a.n == 0 {
		tierRank, sevRk = fixNoTier, len(sevOrder)
	}
	cves = make([]string, 0, len(ids))
	for _, x := range ids {
		if sig.KEV[x.id] {
			kev = true
		}
		if e, ok := sig.EPSS[x.id]; ok && (epss == nil || e > *epss) {
			v := e
			epss = &v
		}
		cves = append(cves, x.id)
	}
	slices.SortFunc(ids, func(a, b idRank) int {
		if ka, kb := sig.KEV[a.id], sig.KEV[b.id]; ka != kb {
			if ka {
				return -1
			}
			return 1
		}
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return strings.Compare(a.id, b.id)
	})
	for i := range ids {
		cves[i] = ids[i].id
	}
	tier = store.Tiers[min(tierRank, fixNoTier-1)] // an action is fixable, so never "watch"
	worst = "UNKNOWN"
	if sevRk < len(sevOrder) {
		for k, v := range sevOrder {
			if v == sevRk {
				worst = k
			}
		}
	}
	switch {
	case doNow:
		bucket = BucketDoNow
	case matters:
		bucket = BucketMatters
	default:
		bucket = BucketBackground
	}
	return tier, bucket, worst, cves, kev, epss
}

func (s *server) common(r *FixAction, host string, cand store.FixCandidates) {
	r.Host = host
	h := cand.Hosts[host]
	r.StaleData = h == nil || !h.ScanOK
	if cc, ok := cand.Containers[[2]string{host, r.Container}]; ok && r.Location == LocContainer && cc.Stale {
		r.StaleData = true // the container is from the last known list
	}
	r.HostOSFamily, r.MachineType, r.IsPVENode = osFamily(h), "unknown", store.IsPVEUnknown
	if h != nil {
		r.HostOSVersion, r.MachineType, r.IsPVENode = plain(h.OSVersion, 32), h.MachineType, h.PVE
	}
}

func capCVEs(cves []string) ([]string, int) {
	total := len(cves)
	if len(cves) > maxFixCVEs {
		cves = slices.Clone(cves[:maxFixCVEs]) // a copy: the rows must not keep the whole list alive
	}
	return cves, total
}

func orString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// packageRowsInto is packageRows appending to dst (at most len(as) rows are added,
// so a dst with that much capacity is not reallocated).
func (s *server) packageRowsInto(dst []FixAction, host string, as []*fixAcc, cand store.FixCandidates, sig proprank.Signals) []FixAction {
	nt := 0
	for _, a := range as {
		nt += len(a.targets)
	}
	targets := make([]store.ProposalTarget, 0, nt)
	byPkg := make(map[string]*fixAcc, len(as))
	for _, a := range as {
		if a.loc == LocHostLanguage {
			continue
		}
		targets = append(targets, a.targets...)
		byPkg[a.name] = a
	}
	opts := fixplan.Opts{Apt: cand.Apts[host], Container: cand.ContainerTypes[host]}
	if opts.Apt == nil {
		opts.Apt = fixplan.UnreadableApt()
	}
	plan := fixplan.BuildWith(targets, nil, opts)
	rows := dst
	for _, a := range as {
		if a.loc == LocHostLanguage {
			rows = append(rows, s.languageRow(host, a, cand, sig))
		}
	}
	for _, g := range plan.Groups {
		for _, u := range g.Upgrades {
			a := byPkg[u.Pkg]
			if a == nil || u.Action == fixplan.ActionContainerKernel {
				continue
			}
			doNow := func(l *store.ListedFinding) bool {
				return cand.DoNow[store.FunnelUnitKey(host, l.Ecosystem, u.Pkg, l.SourceName)]
			}
			tier, bucket, worst, cves, kev, epss := rowFacts(a.fs, sig, doNow)
			reboot := u.Action == fixplan.ActionKernel
			pairs := map[[2]string]bool{}
			for _, l := range a.fs {
				reboot = reboot || l.KernelRebootPending
				pairs[[2]string{l.VulnID, u.Pkg}] = true
			}
			r := FixAction{Location: LocHostPackage, Tier: tier, Bucket: bucket, WorstSeverity: worst, CVECount: len(cves), KEV: kev, MaxEPSS: epss,
				Package: u.Pkg, Installed: u.Installed, TargetVersion: u.Target, Action: u.Action, FixClear: u.Clear, RebootNeeded: reboot}
			r.CVEs, r.CVEsTotal = capCVEs(cves)
			if st, ok := cand.Still[host]; ok && subset(pairs, st.Pairs) {
				r.LastResult, r.LastResultAt = store.StateStillVulnerable, st.UpdatedAt
			}
			s.common(&r, host, cand)
			r.ActionID = actionID(host, r.Location, u.Pkg, u.Installed, u.Target)
			rows = append(rows, r)
		}
	}
	return rows
}

// languageRow is the row of a package of a language ecosystem: one per host, package and
// installed version. The bucket comes from the same funnel unit as for an apt package.
func (s *server) languageRow(host string, a *fixAcc, cand store.FixCandidates, sig proprank.Signals) FixAction {
	f0 := a.fs[0]
	doNow := func(l *store.ListedFinding) bool {
		return cand.DoNow[store.FunnelUnitKey(host, l.Ecosystem, l.Pkg, l.SourceName)]
	}
	tier, bucket, worst, cves, kev, epss := rowFacts(a.fs, sig, doNow)
	target := ""
	for _, l := range a.fs { // the highest fixed version; a list of versions ("1.2.3, 2.0.1") is kept as it is
		if target == "" || (!strings.Contains(l.FixedVersion, ",") && !strings.Contains(target, ",") && fixplan.CompareDeb(l.FixedVersion, target) > 0) {
			target = l.FixedVersion
		}
	}
	r := FixAction{Location: LocHostLanguage, Tier: tier, Bucket: bucket, WorstSeverity: worst, CVECount: len(cves), KEV: kev, MaxEPSS: epss,
		Package: plain(f0.Pkg, 200), Ecosystem: plain(f0.Ecosystem, 32), Installed: plain(f0.Installed, 100), TargetVersion: plain(target, 100), Action: ActionManual}
	if loc, ok := cand.LangLocs[[4]string{host, f0.Ecosystem, f0.Pkg, f0.Installed}]; ok {
		r.Path, r.PathCount = plain(loc.Path, 500), loc.Count
	}
	if f0.Ecosystem == store.EcoNVDCPE { // never a package-update proposal: PatchSight does not run the vendor repo
		r.Note = "update from the vendor repo to >= " + r.TargetVersion
	}
	r.CVEs, r.CVEsTotal = capCVEs(cves)
	s.common(&r, host, cand)
	r.ActionID = actionID(host, r.Location, r.Ecosystem+"/"+r.Package, r.Installed, r.TargetVersion)
	return r
}

func subset(a, b map[[2]string]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return len(a) > 0
}

// fixHostState is what the snapshot knows of one host: the number of its actions
// by bucket and tier, and its freshness data.
type fixHostState struct {
	n       [3][3]int32 // bucket, tier
	info    FixHostInfo
	hasInfo bool
}

// fixSnap is the answer of one scope and host/location query, folded to the host
// level: no row of it is kept. The rows of a page are built again when it is cut.
type fixSnap struct {
	at        time.Time
	generated string
	kev, epss string
	skipped   FixSkipped
	hosts     map[string]*fixHostState // the hosts that have an action
	names     []string                 // their names, sorted
	c         Caller
	q         store.FixCandidatesQuery
	// rows holds the rows of a few hosts (at most fixKeepRows in all): a small
	// answer completely, else the hosts of the last pages. A page that is cut from
	// them needs no second read.
	mu   sync.Mutex
	rows map[string][]FixAction
	rowN int
}

// fixKeepRows is the most rows that a snapshot keeps.
const fixKeepRows = 3000

// keep stores the rows of hosts (sorted, one slice per host) within the bound.
func (sn *fixSnap) keep(byHost map[string][]FixAction) {
	sn.mu.Lock()
	defer sn.mu.Unlock()
	for h, rs := range byHost {
		if _, ok := sn.rows[h]; ok || len(rs) > fixKeepRows {
			continue
		}
		if sn.rows == nil || sn.rowN+len(rs) > fixKeepRows {
			sn.rows, sn.rowN = map[string][]FixAction{}, 0 // the oldest go: start again
		}
		sn.rows[h] = rs
		sn.rowN += len(rs)
	}
}

// fixCacheTTL keeps a folded snapshot for the pages of one cursor walk: it is
// computed from the whole inventory, so each page would pay for all of it. The
// data age of every host is in the answer, so a client can judge it. A snapshot is
// small (a few hundred bytes per host); the cache is bounded by entries and bytes
// all the same: the oldest entries go first.
const (
	fixCacheTTL     = 30 * time.Second
	fixCacheEntries = 8
	fixCacheBytes   = 16 << 20
	// fixHostBytes is the size of the state of one host in a snapshot.
	fixHostBytes = 500
)

type fixCache struct {
	mu sync.Mutex
	m  map[string]*fixSnap
}

func (sn *fixSnap) bytes() int { return 1024 + len(sn.hosts)*fixHostBytes }

// store keeps sn under key within the bounds of the cache (c.mu is held).
func (c *fixCache) store(key string, sn *fixSnap) {
	for k, old := range c.m {
		if time.Since(old.at) >= fixCacheTTL {
			delete(c.m, k)
		}
	}
	if sn.bytes() > fixCacheBytes {
		return
	}
	total := sn.bytes()
	for _, e := range c.m {
		total += e.bytes()
	}
	for len(c.m) > 0 && (total > fixCacheBytes || len(c.m) >= fixCacheEntries) {
		oldest, ok := "", false
		for k, e := range c.m {
			if !ok || e.at.Before(c.m[oldest].at) {
				oldest, ok = k, true
			}
		}
		total -= c.m[oldest].bytes()
		delete(c.m, oldest)
	}
	if c.m == nil {
		c.m = map[string]*fixSnap{}
	}
	c.m[key] = sn
}

func (s *server) fixSnapshot(ctx context.Context, c Caller, q store.FixCandidatesQuery) (*fixSnap, error) {
	tenants := slices.Clone(c.Scope.Tenants)
	slices.Sort(tenants)
	key := fmt.Sprintf("%v|%q|%q|%q", c.Scope.All, tenants, q.Host, q.Location)
	s.fix.mu.Lock() // one computation at a time: a second page waits for the first and then reuses it
	defer s.fix.mu.Unlock()
	if sn := s.fix.m[key]; sn != nil && time.Since(sn.at) < fixCacheTTL {
		return sn, nil
	}
	sn, err := s.computeFixSnapshot(ctx, c, q)
	if err != nil {
		return nil, err
	}
	s.fix.store(key, sn)
	return sn, nil
}

// fixHdr is what a pass over the rows learns beside them.
type fixHdr struct {
	skipped   FixSkipped
	kev, epss string
}

// foldFix builds the action rows of the query, a few hosts at a time, and hands
// them to sink (from several goroutines at once; a batch is not held after sink
// returns). Host findings come in batches of hosts, the container side as a whole.
func (s *server) foldFix(ctx context.Context, c Caller, q store.FixCandidatesQuery, sink func(rows []FixAction, cand *store.FixCandidates)) (fixHdr, error) {
	var hdr fixHdr
	var mu sync.Mutex
	merge := func(sk FixSkipped, sig proprank.Signals, have bool) {
		mu.Lock()
		defer mu.Unlock()
		hdr.skipped.OldKernelBuilds += sk.OldKernelBuilds
		hdr.skipped.VEXLowered += sk.VEXLowered
		if have && hdr.kev == "" {
			hdr.kev, hdr.epss = orOff(sig.KEVState), orOff(sig.EPSSState)
		}
	}
	// signals are read for the CVEs of the batch: KEV and EPSS of those only
	signals := func(cves, hosts map[string]bool) (proprank.Signals, error) {
		if s.o.Rank == nil {
			return proprank.Signals{}, nil
		}
		return s.o.Rank.Signals(ctx, keysOf(cves), keysOf(hosts))
	}
	var hostErr, ctrErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the host side and the container side run side by side
		defer wg.Done()
		hostErr = s.o.Store.FixHostBatches(ctx, c.Scope, q, func(cand store.FixCandidates) error {
			var sig proprank.Signals
			have := len(cand.Findings) > 0
			if have {
				cves, hosts := map[string]bool{}, map[string]bool{}
				for i := range cand.Findings {
					l := &cand.Findings[i]
					cves[strings.ToUpper(l.VulnID)], hosts[strings.ToLower(l.Host)] = true, true
				}
				var err error
				if sig, err = signals(cves, hosts); err != nil {
					return err
				}
			}
			var sk FixSkipped
			accs := s.groupFixFindings(cand, &sk)
			hostsOf := map[string][]*fixAcc{}
			for _, a := range accs {
				hostsOf[a.host] = append(hostsOf[a.host], a)
			}
			n := 0
			for _, as := range hostsOf {
				n += len(as)
			}
			rows := make([]FixAction, 0, n)
			for host, as := range hostsOf {
				rows = s.packageRowsInto(rows, host, as, cand, sig)
			}
			merge(sk, sig, have)
			sink(rows, &cand)
			return nil
		})
	}()
	go func() {
		defer wg.Done()
		ctrErr = s.o.Store.FixContainerBatches(ctx, c.Scope, q, func(cand store.FixCandidates) error {
			cves, hosts := map[string]bool{}, map[string]bool{}
			for _, ct := range cand.Ctrs {
				hosts[strings.ToLower(ct.Host)] = true
				for _, l := range ct.Extra {
					cves[strings.ToUpper(l.VulnID)] = true
				}
			}
			for _, imgf := range cand.Images {
				for _, f := range imgf {
					cves[strings.ToUpper(f.VulnID)] = true
				}
			}
			sig, err := signals(cves, hosts)
			if err != nil {
				return err
			}
			var sk FixSkipped
			rows := s.compactContainerRows(nil, cand, sig, &sk)
			merge(sk, sig, true)
			sink(rows, &cand)
			return nil
		})
	}()
	wg.Wait()
	return hdr, cmp.Or(hostErr, ctrErr)
}

// computeFixSnapshot folds the whole answer of the query to the host level.
func (s *server) computeFixSnapshot(ctx context.Context, c Caller, q store.FixCandidatesQuery) (*fixSnap, error) {
	sn := &fixSnap{at: time.Now(), generated: s.now().UTC().Format(time.RFC3339), hosts: map[string]*fixHostState{}, c: c, q: q}
	var mu sync.Mutex
	var kept []FixAction // every row, while there are few of them
	overflow := false
	hdr, err := s.foldFix(ctx, c, q, func(rows []FixAction, cand *store.FixCandidates) {
		mu.Lock()
		defer mu.Unlock()
		if !overflow {
			if kept = append(kept, rows...); len(kept) > fixKeepRows {
				kept, overflow = nil, true
			}
		}
		for i := range rows {
			r := &rows[i]
			st := sn.hosts[r.Host]
			if st == nil {
				st = &fixHostState{}
				if h := cand.Hosts[r.Host]; h != nil {
					st.info = FixHostInfo{Name: h.Name, PackagesAt: h.PackagesAt, LastReportAt: h.ReportedAt, LastScanAt: h.ScannedAt,
						LastScanOK: h.ScanOK, RebootRequired: h.RebootRequired}
					st.hasInfo = true
				}
				sn.hosts[r.Host] = st
			}
			st.n[fixBucketIdx(r.Bucket)][store.TierRank(r.Tier)]++
		}
	})
	if err != nil {
		return nil, err
	}
	sn.skipped, sn.kev, sn.epss = hdr.skipped, orOff(hdr.kev), orOff(hdr.epss)
	sn.names = make([]string, 0, len(sn.hosts))
	for h := range sn.hosts {
		sn.names = append(sn.names, h)
	}
	slices.Sort(sn.names)
	if !overflow {
		sortFixRows(kept)
		byHost := map[string][]FixAction{}
		for _, r := range kept {
			byHost[r.Host] = append(byHost[r.Host], r)
		}
		sn.keep(byHost)
	}
	return sn, nil
}

// sortFixRows puts rows in the order of the answer.
func sortFixRows(rows []FixAction) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		return rowNameP(a) < rowNameP(b)
	})
}

// fixRowsOf returns the rows of the given hosts, in the order of the answer: from
// the rows that the snapshot keeps, else built again.
func (s *server) fixRowsOf(ctx context.Context, sn *fixSnap, hosts []string) ([]FixAction, error) {
	var out []FixAction
	var miss []string
	sn.mu.Lock()
	for _, h := range hosts {
		if rs, ok := sn.rows[h]; ok {
			out = append(out, rs...)
		} else {
			miss = append(miss, h)
		}
	}
	sn.mu.Unlock()
	if len(miss) > 0 {
		q := sn.q
		q.Host, q.Hosts = "", miss
		var mu sync.Mutex
		var rows []FixAction
		if _, err := s.foldFix(ctx, sn.c, q, func(rs []FixAction, _ *store.FixCandidates) {
			mu.Lock()
			rows = append(rows, rs...)
			mu.Unlock()
		}); err != nil {
			return nil, err
		}
		sortFixRows(rows)
		byHost := map[string][]FixAction{}
		for _, r := range rows {
			byHost[r.Host] = append(byHost[r.Host], r)
		}
		sn.keep(byHost)
		out = append(out, rows...)
	}
	sortFixRows(out)
	return out, nil
}

// imgAgg is the facts of the findings of one image, as every container that runs
// it without exceptions has them. The CVE list is shared by those containers.
type imgAgg struct {
	ok                  bool // at least one finding counts
	tier, bucket, worst string
	cves                []string
	kev                 bool
	epss                *float64
	fixable, vexLowered int
}

// aggImage folds the findings of an image that a container has: the findings
// of the digest without skip (sorted ids), then extra.
func aggImage(base []store.FixImgFinding, skip, unlowered []int64, extra []store.ListedFinding, sig proprank.Signals) imgAgg {
	var a factAcc
	var g imgAgg
	pairs := map[[2]string]bool{}
	for _, f := range base {
		if len(skip) > 0 {
			if _, hit := slices.BinarySearch(skip, f.ID); hit {
				continue
			}
		}
		if f.Lowered && !slices.Contains(unlowered, f.ID) {
			g.vexLowered++
			continue
		}
		if store.IsContainerNoEffectPackage(f.Pkg) {
			continue
		}
		a.add(f.VulnID, f.Severity, f.Tier, false)
		pairs[[2]string{f.VulnID, f.Pkg}] = true
	}
	for _, l := range extra {
		if l.Vex != nil && l.Vex.Lowered {
			g.vexLowered++
			continue
		}
		if store.IsContainerNoEffectPackage(l.Pkg) {
			continue
		}
		a.add(l.VulnID, l.Severity, store.TierRank(l.Priority()), false)
		pairs[[2]string{l.VulnID, l.Pkg}] = true
	}
	g.ok = a.n > 0
	if g.ok {
		g.tier, g.bucket, g.worst, g.cves, g.kev, g.epss = a.finish(sig)
		g.fixable = len(pairs)
	}
	return g
}

// compactContainerRows builds the rows of the containers from the compact form:
// the facts of an image are computed once and shared by its plain containers.
func (s *server) compactContainerRows(dst []FixAction, cand store.FixCandidates, sig proprank.Signals, sk *FixSkipped) []FixAction {
	plain1 := map[string]imgAgg{}
	rows := dst
	for _, ct := range cand.Ctrs {
		var g imgAgg
		if len(ct.Skip) == 0 && len(ct.Unlowered) == 0 && len(ct.Extra) == 0 {
			var ok bool
			if g, ok = plain1[ct.Digest]; !ok {
				g = aggImage(cand.Images[ct.Digest], nil, nil, nil, sig)
				plain1[ct.Digest] = g
			}
		} else {
			g = aggImage(cand.Images[ct.Digest], ct.Skip, ct.Unlowered, ct.Extra, sig)
		}
		sk.VEXLowered += g.vexLowered
		if !g.ok {
			continue
		}
		cc := cand.Containers[[2]string{ct.Host, ct.Name}]
		bucket := g.bucket
		if cand.DoNowCtr[[2]string{ct.Host, ct.Name}] {
			bucket = BucketDoNow // the container is in an image unit of the funnel
		}
		r := FixAction{Location: LocContainer, Tier: g.tier, Bucket: bucket, WorstSeverity: g.worst, CVECount: len(g.cves), KEV: g.kev, MaxEPSS: g.epss,
			Container: ct.Name, ImageRef: plain(orString(cc.ImageRef, ct.ImageRef), 300), ImageDigest: cc.ImageDigest,
			ComposeProject: plain(orString(cc.ComposeProject, ct.Project), 100), State: plain(cc.State, 32),
			ComposeWorkingDir: inventory.CleanComposePath(cc.ComposeWorkingDir), ComposeConfigFiles: inventory.CleanComposeFiles(cc.ComposeConfigFiles),
			FixableInImage: g.fixable, Note: containerNote}
		n := min(len(g.cves), maxFixCVEs)
		r.CVEs, r.CVEsTotal = g.cves[:n:n], len(g.cves)
		s.common(&r, ct.Host, cand)
		r.ActionID = actionID(ct.Host, r.Location, ct.Name+"@"+r.ImageDigest, "", "")
		rows = append(rows, r)
	}
	return rows
}
