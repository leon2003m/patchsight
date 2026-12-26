package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// Location filter values of CombinedFilter.
const (
	LocHost      = "host"
	LocContainer = "container"
)

// CombinedFilter is a FindingFilter plus the location and priority filters of
// /vulns. Zero values mean "no filter".
type CombinedFilter struct {
	FindingFilter
	Location string // "" (all) | LocHost | LocContainer
	Priority string // "" (all) | a tier
	Fix      string // "" (all) | FixAvailable | FixNone | FixParked
	// CVE selects the findings of exactly this id ("" = no filter), unlike the
	// search text, which also matches longer ids.
	CVE string
	// Sort and Desc order ListCombinedPage: Sort is one of the Sort* keys ("" =
	// the urgency order); rows with an equal key keep the urgency order.
	Sort string
	Desc bool
	// Park applies the store's parking rule (park.go): without it every row is
	// treated as not parked. With it, Fix "" and FixAvailable leave the parked
	// findings out of the rows and of every count except FixCounts, FixNone lists
	// all findings without a fix, parked or not, and FixParked lists only the parked ones.
	Park         bool
	parkCutoff   string    // set per call: first_seen before it (and no fix) is parked; "" = off
	statusCutoff string    // the parking cutoff of the sort "affstatus" (cve_affected.go)
	cache        *rowCache // set per CVE page request: the rows a search text matches, read once
	// early is called once by listCombinedPage with the filter it uses and the exception rows, when they are
	// complete and before the page rows are picked (listVulns starts the CVE side of the page there)
	early func(CombinedFilter, []excRow)
	// FindingFilter.Kernel applies to host groups; container rows are never kernel_inactive.
}

// ListedFinding is one row of /vulns: a host package finding or one finding of
// one container. Row model: one row per (host, container, finding), so an
// image that runs in two containers of a host gives two rows.
type ListedFinding struct {
	Finding
	// Container is "" for a host package finding; otherwise the container name.
	Container, ImageRef, ComposeProject string
	// HostOS is the host's OS name (hosts.os_pretty) of a host package row; filled for the
	// shown page only by FillHostOS, "" when unknown or for a container row.
	HostOS string
	// Image is the image repository an assessment of a container finding is
	// keyed by ("" for a host finding and for a container that cannot be assessed).
	Image string
	// Vendor is what the distribution says about this finding (nil = nothing
	// known). Derived by the page handler (VerdictsOf), never stored with the
	// finding, and it changes nothing about counting, priority or visibility.
	Vendor *VendorVerdict
}

// Fix filter values of CombinedFilter.
const (
	FixAvailable = "available"
	FixNone      = "none"
	FixParked    = "parked" // no fix for more than the configured days (Store.ParkDays)
)

// keepParked reports whether a row with the given parked state belongs to the
// view: the default view and fix=available leave parked rows out, fix=none
// shows every row without a fix, fix=parked only the parked ones.
func (f CombinedFilter) keepParked(parked bool) bool {
	switch f.Fix {
	case FixNone:
		return true
	case FixParked:
		return parked
	}
	return !parked
}

// FixNote is the warning shown next to a fixed version: "update the image" for
// a container finding, "update from the vendor repo" for a nvd-cpe finding, "manual fix needed" for another host
// package that is not a deb, else "". Kernel builds that are not booted show their own text, so no
// note. The template and the fix counts both use this.
func (l ListedFinding) FixNote() string {
	switch {
	case l.KernelInactive || l.FixedVersion == "":
		return ""
	case l.Container != "":
		return "update the image"
	case l.Ecosystem == EcoNVDCPE:
		return "update from the vendor repo"
	case l.Ecosystem != "deb":
		return "manual fix needed"
	}
	return ""
}

// FixCounts counts findings by fix state.
type FixCounts struct {
	OS     int // fix available, plain OS package update
	Manual int // fix available, manual or image update
	None   int // no fix yet (parked ones included: it is what fix=none lists)
	Parked int // of None, the parked ones (see park.go; 0 when parking is off)
}

// Available is the number of findings with a fix.
func (c FixCounts) Available() int { return c.OS + c.Manual }

// Total is the number of findings counted.
func (c FixCounts) Total() int { return c.OS + c.Manual + c.None }

// Tier counts findings of one priority tier by location.
type TierCount struct{ Host, Container int }

// CombinedList is the result of ListCombined.
type CombinedList struct {
	Findings []ListedFinding // at most the limit, most urgent first
	// Assessed are the host findings with a current, unexpired not_affected
	// assessment (see assessment.go), host package findings and container image
	// findings alike. They are not in Findings, Total, Counts or the unknown
	// counts: they are not open.
	Assessed []ListedFinding
	Total    int // rows matching every filter
	// FixCounts over the rows matching every filter except Fix.
	FixCounts FixCounts
	// Counts per tier over the rows matching every filter except Priority.
	Counts map[string]TierCount
	// UnknownVector and UnknownImpact count matching rows (all filters) with an
	// unknown attack vector or impact.
	UnknownVector, UnknownImpact int
	// Containers on the filtered hosts without a successful image scan (failed,
	// pending, skipped): they contribute no rows, which is not "clean".
	// ContainersLimited had a successful scan that could not judge everything.
	ContainersNotScanned, ContainersLimited int
	// ContainersMissing is the part of ContainersNotScanned whose image is no
	// longer in the registry (ImageMissing).
	ContainersMissing int
}

// setPark fixes the parking cutoff of this call (none unless the filter asks for it).
func (f *CombinedFilter) setPark(s *Store) {
	f.parkCutoff = ""
	if f.Park {
		f.parkCutoff = s.parkCutoffKept()
	}
}

// ListCombined returns the host package findings and the findings of scanned
// containers that match f, ordered by priority (now first), severity,
// remote-unauthenticated first, impact (worst first), host, package and id.
// Only containers whose image has a successful scan contribute rows. The
// priority is derived in Go (Priority), so the filtered set is held in memory
// before it is cut to limit. The container query reuses the host where clause
// as is: its columns exist in only one of the joined tables (host in
// containers, the rest in image_findings), so no aliases are needed.
func (s *Store) ListCombined(ctx context.Context, f CombinedFilter, limit int) (CombinedList, error) {
	return s.ListCombinedScoped(ctx, AllScope, f, limit)
}

// listCombinedSlow is ListCombinedScoped by the book: it reads every matching
// finding row, groups them in Go and counts and sorts everything in memory. It
// is the reference of combined_fast.go (the tests compare the two) and the
// fallback for filters the fast path does not take.
func (s *Store) listCombinedSlow(ctx context.Context, sc Scope, f CombinedFilter, limit int) (CombinedList, error) {
	f.scope = sc
	f.setPark(s)
	var rows, assessed []ListedFinding
	if f.Location != LocContainer {
		hs, err := s.hostGroups(ctx, f.FindingFilter)
		if err != nil {
			return CombinedList{}, err
		}
		for _, h := range hs {
			if h.Assessment != nil && h.Assessment.Active {
				assessed = append(assessed, ListedFinding{Finding: h})
				continue
			}
			rows = append(rows, ListedFinding{Finding: h})
		}
	}
	if f.Location != LocHost && f.Kernel != KernelOnlyInactive && f.Kernel != KernelOnlyReboot && f.Orphan != OrphanOnly && f.ThirdParty != ThirdOnly {
		where, args := f.where(false)
		cur, err := s.currentImageAssessments(ctx, sc, f.Host)
		if err != nil {
			return CombinedList{}, err
		}
		cs, err := queryAll(ctx, s.db, `SELECT c.host,c.name,c.image_ref,c.compose_project,`+containerRepoSQL("c")+`,
 i.pkg,i.installed,i.vuln_id,i.severity,i.fixed_version,i.status,i.title,i.url,i.attack_vector,i.priv_required,i.user_interaction,i.impact,i.remote_unauth,
 i.vex_status,i.vex_statement,i.vex_source,i.vex_url,i.kev,`+s.vexLoweredSQL("i.")+`
FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
`+where+` AND c.ref_ok=1`,
			func(r *sql.Rows, l *ListedFinding) error {
				f := &l.Finding
				var vs, vt, vsrc, vu string
				var low bool
				if err := r.Scan(&f.Host, &l.Container, &l.ImageRef, &l.ComposeProject, &l.Image,
					&f.Pkg, &f.Installed, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
					&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &vs, &vt, &vsrc, &vu, &f.KEV, &low); err != nil {
					return err
				}
				f.Vex = vexOf(vs, vt, vsrc, vu, low)
				return nil
			}, args...)
		if err != nil {
			return CombinedList{}, err
		}
		for _, c := range cs {
			if !validImageRepo(c.Image) {
				c.Image = "" // cannot hold an assessment: stays open
			} else if a := cur[[3]string{c.Host, c.Image, c.VulnID}]; a != nil {
				c.Assessment = a
				if c.Vex != nil && vexOverridden(a) {
					c.Vex.Lowered = false // a human assessment wins over the maintainer
				}
				if a.Active {
					assessed = append(assessed, c)
					continue
				}
			}
			rows = append(rows, c)
		}
	}
	slices.SortFunc(assessed, compareListed)
	out := CombinedList{Counts: map[string]TierCount{}, Assessed: assessed}
	var kept []ListedFinding
	for _, r := range rows {
		t := r.Priority()
		parked := r.Container == "" && isParked(f.parkCutoff, r.FixedVersion, r.FirstSeen)
		if f.keepParked(parked) {
			c := out.Counts[t]
			if r.Container == "" {
				c.Host++
			} else {
				c.Container++
			}
			out.Counts[t] = c
		}
		if f.Priority != "" && t != f.Priority {
			continue
		}
		switch {
		case r.FixedVersion == "":
			out.FixCounts.None++
			if parked {
				out.FixCounts.Parked++
			}
		case r.FixNote() == "":
			out.FixCounts.OS++
		default:
			out.FixCounts.Manual++
		}
		if (f.Fix == FixAvailable && r.FixedVersion == "") || (f.Fix == FixNone && r.FixedVersion != "") {
			continue
		}
		if !f.keepParked(parked) {
			continue
		}
		if r.AttackVector == Unknown {
			out.UnknownVector++
		}
		if r.Impact == Unknown {
			out.UnknownImpact++
		}
		kept = append(kept, r)
	}
	out.Total = len(kept)
	slices.SortFunc(kept, compareListed)
	if len(kept) > limit {
		kept = kept[:limit]
	}
	out.Findings = kept
	var err error
	out.ContainersNotScanned, out.ContainersLimited, out.ContainersMissing, err = s.containerCoverage(ctx, sc, f.Host, f.Hosts)
	return out, err
}

var severityRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

func rankOf(m map[string]int, k string) int {
	if i, ok := m[k]; ok {
		return i
	}
	return len(m)
}

func impactRank(imp string) int {
	if i := slices.Index(Impacts, imp); i >= 0 {
		return i
	}
	return len(Impacts)
}

func compareListed(a, b ListedFinding) int {
	if c := TierRank(a.Priority()) - TierRank(b.Priority()); c != 0 {
		return c
	}
	if c := rankOf(severityRank, a.Severity) - rankOf(severityRank, b.Severity); c != 0 {
		return c
	}
	if a.RemoteUnauth != b.RemoteUnauth {
		if a.RemoteUnauth {
			return -1
		}
		return 1
	}
	if c := impactRank(a.Impact) - impactRank(b.Impact); c != 0 {
		return c
	}
	for _, c := range []int{strings.Compare(a.Host, b.Host), strings.Compare(a.Pkg, b.Pkg), strings.Compare(a.VulnID, b.VulnID),
		strings.Compare(a.Container, b.Container), strings.Compare(a.Installed, b.Installed), strings.Compare(a.Ecosystem, b.Ecosystem)} {
		if c != 0 {
			return c
		}
	}
	return 0
}

// containerCoverage counts the containers on the hosts selected by host and
// hosts (as in FindingFilter) that have no successful image scan, and those
// whose successful scan carries limits.
func (s *Store) containerCoverage(ctx context.Context, sc Scope, host string, hosts []string) (notScanned, limited, missing int, err error) {
	hostsJSON := ""
	if hosts != nil {
		b, _ := json.Marshal(hosts)
		hostsJSON = string(b)
	}
	err = s.db.QueryRowContext(ctx, `SELECT
 COALESCE(SUM(s.digest IS NULL),0),
 COALESCE(SUM(s.digest IS NOT NULL AND s.limits<>''),0),
 COALESCE(SUM(CASE WHEN c.ref_ok=1 THEN EXISTS(SELECT 1 FROM image_scans m WHERE m.digest=c.image_digest AND m.ok=0 AND m.error LIKE '`+NotInRegistryPrefix+`%')
   WHEN c.scan_ref<>'' THEN EXISTS(SELECT 1 FROM image_ref_scans m WHERE m.digest=c.image_digest AND m.ref=c.scan_ref AND m.ok=0 AND m.error LIKE '`+NotInRegistryPrefix+`%') END),0)
FROM containers c LEFT JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 AND c.ref_ok=1
WHERE (?1='' OR c.host=?1) AND (?2='' OR c.host IN (SELECT value FROM json_each(?2))) AND `+hostScopeSQL("c.host", "?3"), host, hostsJSON, sc.json()).
		Scan(&notScanned, &limited, &missing)
	return
}
