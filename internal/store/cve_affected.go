package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// The table "Affected here" of the CVE page (docs/SCALE.md, section 34): the findings of one CVE in a scope, sorted and
// cut to a page. The rows of a page come from the paged findings list (ListCombinedPage, ORDER BY with LIMIT and OFFSET);
// only the few assessed rows (and, for the status sort, the few reboot-pending rows) are merged in Go. The result equals
// the slow path (every row of the CVE read and sorted in Go), which the tests compare for every sort and direction.

// Sort keys of the table.
const (
	AffHost      = "host"
	AffLocation  = "location"
	AffPackage   = "pkg"
	AffInstalled = "installed"
	AffFixed     = "fixed"
	AffStatus    = "status"
	AffSeen      = "seen"
)

// Status ranks of a row of the table (the order of the status column).
const (
	AffOpen     = 0 // open (fix or no fix), also under investigation
	AffReboot   = 1 // fixed, reboot pending
	AffParked   = 2 // no fix for the park days
	AffAssessed = 3 // assessed not affected
)

// CVEAffectedRow is one row of the table with its status rank.
type CVEAffectedRow struct {
	ListedFinding
	Rank int
}

// CVEAffectedSpec is the page and the order of CVEAffectedPage. An unknown Sort leaves the order of the findings list.
type CVEAffectedSpec struct {
	Sort          string
	Desc          bool
	Offset, Limit int
}

// useAffectedFast lets the tests switch the paged read off to compare it with the slow path.
var useAffectedFast = true

// useAffectedStatusKey lets the tests read the status sort by its four segments (the first paged read) instead of by one key.
var useAffectedStatusKey = true

func affectedRank(f *ListedFinding, cutoff string) int {
	switch {
	case f.Assessment != nil && !f.Assessment.Expired && f.Assessment.State == "under_investigation":
		return AffOpen
	case f.KernelRebootPending:
		return AffReboot
	case f.Container == "" && f.FixedVersion == "" && cutoff != "" && f.FirstSeen != "" && f.FirstSeen < cutoff:
		return AffParked
	}
	return AffOpen
}

// affectedKey compares two rows by the column of the sort (ascending); 0 = a tie.
func affectedKey(sort string) func(a, b *CVEAffectedRow) int {
	switch sort {
	case AffHost:
		return func(a, b *CVEAffectedRow) int { return cmp.Compare(a.Host, b.Host) }
	case AffLocation:
		return func(a, b *CVEAffectedRow) int {
			return cmp.Compare(a.Container+"\x00"+a.ImageRef, b.Container+"\x00"+b.ImageRef)
		}
	case AffPackage:
		return func(a, b *CVEAffectedRow) int { return cmp.Compare(a.DisplayPkg(), b.DisplayPkg()) }
	case AffInstalled:
		return func(a, b *CVEAffectedRow) int { return cmp.Compare(a.Installed, b.Installed) }
	case AffFixed:
		return func(a, b *CVEAffectedRow) int {
			return cmp.Compare(b2i(a.FixedVersion == ""), b2i(b.FixedVersion == ""))
		}
	case AffStatus:
		return func(a, b *CVEAffectedRow) int { return cmp.Compare(a.Rank, b.Rank) }
	case AffSeen:
		return func(a, b *CVEAffectedRow) int { return cmp.Compare(a.FirstSeen, b.FirstSeen) }
	}
	return nil
}

// CVEAffectedPage returns the page of the table and the number of rows (open and assessed).
func (s *Store) CVEAffectedPage(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec) ([]CVEAffectedRow, int, error) {
	if useAffectedFast && affectedFastSort(spec.Sort) {
		inv, err := s.hasUnderInvestigation(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		if !inv {
			return s.affectedFast(ctx, sc, id, spec)
		}
	}
	return s.affectedSlow(ctx, sc, id, spec)
}

func affectedFastSort(k string) bool {
	switch k {
	case AffHost, AffSeen, AffFixed, AffStatus, AffPackage, AffLocation, AffInstalled:
		return true
	}
	return true // the four keyed sorts, and the order of the list (no sort)
}

// hasUnderInvestigation reports an assessment "under investigation" for the CVE (such a row stays open whatever else it is;
// the paged read leaves it to the slow path).
func (s *Store) hasUnderInvestigation(ctx context.Context, id string) (bool, error) {
	return s.queryPositive(ctx, `SELECT EXISTS (SELECT 1 FROM assessments WHERE vuln_id=?1 AND state='under_investigation')`, id)
}

// affectedSlow reads every row of the CVE and sorts them in Go: the reference of the paged read.
func (s *Store) affectedSlow(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec) ([]CVEAffectedRow, int, error) {
	l, err := s.ListCombinedScoped(ctx, sc, CombinedFilter{CVE: id}, 1<<30)
	if err != nil {
		return nil, 0, err
	}
	cutoff := s.affectedCutoff()
	rows := make([]CVEAffectedRow, 0, len(l.Findings)+len(l.Assessed))
	for i := range l.Findings {
		rows = append(rows, CVEAffectedRow{ListedFinding: l.Findings[i], Rank: affectedRank(&l.Findings[i], cutoff)})
	}
	for i := range l.Assessed {
		rows = append(rows, CVEAffectedRow{ListedFinding: l.Assessed[i], Rank: AffAssessed})
	}
	if k := affectedKey(spec.Sort); k != nil {
		slices.SortStableFunc(rows, func(a, b CVEAffectedRow) int {
			if spec.Desc {
				return k(&b, &a)
			}
			return k(&a, &b)
		})
	}
	lo := min(max(spec.Offset, 0), len(rows))
	return rows[lo:min(lo+spec.Limit, len(rows))], len(rows), nil
}

// affectedCutoff is the first_seen value that separates parked from fresh findings ("" = parking is off).
func (s *Store) affectedCutoff() string {
	f := CombinedFilter{Park: true}
	f.setPark(s)
	return f.parkCutoff
}

// affectedID names a row (the same finding in the two reads).
func affectedID(f *ListedFinding) string {
	return strings.Join([]string{f.Host, f.Container, f.ImageRef, f.Ecosystem, f.Pkg, f.Installed, f.VulnID, f.Path}, "\x1f")
}

// affectedFast reads the page of the table in SQL.
func (s *Store) affectedFast(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec) ([]CVEAffectedRow, int, error) {
	cutoff := s.affectedCutoff()
	if affectedKey(spec.Sort) == nil { // the order of the list: open rows, then the assessed ones
		return s.affectedList(ctx, sc, id, spec, cutoff)
	}
	if spec.Sort != AffStatus || useAffectedStatusKey {
		return s.affectedByKey(ctx, sc, id, spec, cutoff)
	}
	return s.affectedByStatus(ctx, sc, id, spec, cutoff)
}

func sortKeyOf(k string) string {
	switch k {
	case AffHost:
		return SortHost
	case AffPackage:
		return SortDispPkg
	case AffLocation:
		return SortLoc
	case AffInstalled:
		return SortInst
	case AffStatus:
		return SortAffStatus
	case AffSeen:
		return SortSeen
	case AffFixed:
		return SortFix
	}
	return ""
}

// affectedByKey: the sorts that have a key in the findings list. The assessed rows (few) are merged into the window of
// open rows: a row at position p of the merged list has at most p open rows before it and at least p-A.
func (s *Store) affectedByKey(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec, cutoff string) ([]CVEAffectedRow, int, error) {
	// the assessed rows come with every read of the list; the first read has the window of the rows with no
	// assessed ones known, so the window is read twice only when it is needed (never, when there is no assessed row)
	f := CombinedFilter{CVE: id, Sort: sortKeyOf(spec.Sort), Desc: spec.Desc, statusCutoff: cutoff}
	probe, err := s.ListCombinedPage(ctx, sc, f, 0, 0)
	if err != nil {
		return nil, 0, err
	}
	assessed := probe.Assessed
	nA := len(assessed)
	total := probe.Total + nA
	lo := max(spec.Offset-nA, 0)
	hi := min(spec.Offset+spec.Limit, probe.Total)
	var win []CVEAffectedRow
	if hi > lo {
		l, err := s.ListCombinedPage(ctx, sc, f, lo, hi-lo)
		if err != nil {
			return nil, 0, err
		}
		for i := range l.Findings {
			win = append(win, CVEAffectedRow{ListedFinding: l.Findings[i], Rank: affectedRank(&l.Findings[i], cutoff)})
		}
	}
	k := affectedKey(spec.Sort)
	dir := func(a, b *CVEAffectedRow) int {
		if spec.Desc {
			return k(b, a)
		}
		return k(a, b)
	}
	as := make([]CVEAffectedRow, nA)
	for i := range assessed {
		as[i] = CVEAffectedRow{ListedFinding: assessed[i], Rank: AffAssessed}
	}
	slices.SortStableFunc(as, func(a, b CVEAffectedRow) int { return dir(&a, &b) }) // assessed rows keep the order of the list among equal keys
	var m []CVEAffectedRow
	start := lo
	switch {
	case len(win) == 0:
		if probe.Total > 0 { // the page is past the last row
			return nil, total, nil
		}
		m, start = as, 0
	default:
		cb := 0
		for cb < nA && dir(&as[cb], &win[0]) < 0 {
			cb++
		}
		if lo == 0 {
			m = append(m, as[:cb]...)
			start = 0
		} else {
			start = lo + cb
		}
		a := cb
		for _, w := range win {
			for a < nA && dir(&as[a], &w) < 0 {
				m = append(m, as[a])
				a++
			}
			m = append(m, w)
		}
		m = append(m, as[a:]...)
	}
	from := min(max(spec.Offset-start, 0), len(m))
	return m[from:min(from+spec.Limit, len(m))], total, nil
}

// affectedByStatus: the status sort is the order of four segments (each in the order of the list): open rows, rows with a
// reboot pending, parked rows, assessed rows (reversed segment order for a descending sort).
func (s *Store) affectedByStatus(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec, cutoff string) ([]CVEAffectedRow, int, error) {
	all, err := s.ListCombinedPage(ctx, sc, CombinedFilter{CVE: id}, 0, 0)
	if err != nil {
		return nil, 0, err
	}
	assessed := all.Assessed
	reboot, err := s.ListCombinedPage(ctx, sc, CombinedFilter{CVE: id, FindingFilter: FindingFilter{Kernel: KernelOnlyReboot}}, 0, 1<<30)
	if err != nil {
		return nil, 0, err
	}
	rb := map[string]bool{}
	for i := range reboot.Findings {
		rb[affectedID(&reboot.Findings[i])] = true
	}
	// the open rows that are not parked: the list with parking applied
	pv, err := s.ListCombinedPage(ctx, sc, CombinedFilter{CVE: id, Park: true}, 0, 0)
	if err != nil {
		return nil, 0, err
	}
	n0 := pv.Total - len(reboot.Findings)
	n1 := len(reboot.Findings)
	n2 := all.Total - pv.Total
	n3 := len(assessed)
	total := all.Total + n3
	sizes := [4]int{n0, n1, n2, n3}
	order := [4]int{0, 1, 2, 3}
	if spec.Desc {
		order = [4]int{3, 2, 1, 0}
	}
	var out []CVEAffectedRow
	pos := 0
	for _, seg := range order {
		sz := sizes[seg]
		segLo, segHi := pos, pos+sz
		pos = segHi
		a, b := max(spec.Offset, segLo), min(spec.Offset+spec.Limit, segHi)
		if b <= a {
			continue
		}
		rows, err := s.affectedSegment(ctx, sc, id, seg, a-segLo, b-a, reboot.Findings, assessed, rb, cutoff)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, rows...)
	}
	return out, total, nil
}

// affectedSegment reads rows [off, off+n) of one status segment.
func (s *Store) affectedSegment(ctx context.Context, sc Scope, id string, seg, off, n int, reboot, assessed []ListedFinding, rb map[string]bool, cutoff string) ([]CVEAffectedRow, error) {
	mk := func(fs []ListedFinding, rank int) []CVEAffectedRow {
		out := make([]CVEAffectedRow, len(fs))
		for i := range fs {
			out[i] = CVEAffectedRow{ListedFinding: fs[i], Rank: rank}
		}
		return out
	}
	switch seg {
	case AffAssessed:
		return mk(assessed[off:off+n], AffAssessed), nil
	case AffReboot:
		return mk(reboot[off:off+n], AffReboot), nil
	case AffParked:
		l, err := s.ListCombinedPage(ctx, sc, CombinedFilter{CVE: id, Park: true, Fix: FixParked}, off, n)
		if err != nil {
			return nil, err
		}
		return mk(l.Findings, AffParked), nil
	}
	// open rows: the list with parking applied, without the reboot rows. A reboot row before the window shifts it: the
	// number of them before the first row of the window is known by the order of the list.
	r := len(reboot)
	lo := max(off-r, 0)
	l, err := s.ListCombinedPage(ctx, sc, CombinedFilter{CVE: id, Park: true}, lo, off+n+r-lo)
	if err != nil {
		return nil, err
	}
	if len(l.Findings) == 0 {
		return nil, nil
	}
	first := rowOfListed(0, 0, &l.Findings[0])
	before := 0
	for i := range reboot {
		x := rowOfListed(0, 0, &reboot[i])
		if cmpUrgency(&x, &first) < 0 {
			before++
		}
	}
	// index among the rows that are not reboot rows: the rows of the list before the window hold `before` reboot rows
	idx := lo - before
	var out []CVEAffectedRow
	for i := range l.Findings {
		if rb[affectedID(&l.Findings[i])] {
			continue
		}
		if idx >= off && idx < off+n {
			out = append(out, CVEAffectedRow{ListedFinding: l.Findings[i], Rank: affectedRank(&l.Findings[i], cutoff)})
		}
		idx++
	}
	return out, nil
}

// affectedList: no sort. The open rows are in the order of the findings list, the assessed rows follow them.
func (s *Store) affectedList(ctx context.Context, sc Scope, id string, spec CVEAffectedSpec, cutoff string) ([]CVEAffectedRow, int, error) {
	f := CombinedFilter{CVE: id}
	var rows []CVEAffectedRow
	l, err := s.ListCombinedPage(ctx, sc, f, spec.Offset, spec.Limit)
	if err != nil {
		return nil, 0, err
	}
	for i := range l.Findings {
		rows = append(rows, CVEAffectedRow{ListedFinding: l.Findings[i], Rank: affectedRank(&l.Findings[i], cutoff)})
	}
	total := l.Total + len(l.Assessed)
	if need := spec.Limit - len(rows); need > 0 {
		from := max(spec.Offset-l.Total, 0)
		for i := from; i < len(l.Assessed) && need > 0; i, need = i+1, need-1 {
			rows = append(rows, CVEAffectedRow{ListedFinding: l.Assessed[i], Rank: AffAssessed})
		}
	}
	return rows, total, nil
}
