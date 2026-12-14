package store

import (
	"context"
	"database/sql"
	"patchsight/internal/images"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Bounds of the fleet-wide container view (the /containers page).
const (
	MaxContainerQueryRunes = 100
	// MaxContainerImagesPage is the default number of images (repositories) per
	// page; MaxContainerImagesPageSize bounds a requested Limit.
	MaxContainerImagesPage     = 25
	MaxContainerImagesPageSize = 500
	// MaxContainerRefs, MaxContainerUses bound the lines per image and per
	// image reference; the counts stay exact.
	MaxContainerRefs = 50
	MaxContainerUses = 50
	// containerRowCap is a hard cap on the container rows read.
	containerRowCap = 20000
)

// keyDocker is the Zabbix item key of the container list (collector.KeyDocker).
const keyDocker = "patchsight.docker.containers"

// ContainerFilter selects the containers of ContainerInventoryScoped.
type ContainerFilter struct {
	// Query is a case-insensitive (ASCII) substring of the container name, image
	// reference or compose project. Empty = every container.
	Query string
	// Offset is the first image group.
	Offset int
	// Limit is the page size (1..MaxContainerImagesPageSize, default MaxContainerImagesPage).
	Limit int
	// Sort is one of "name", "containers", "hosts", "digests", "digest", "scan",
	// "findings"; anything else means name ascending. Desc reverses it. Ties are
	// broken by name. Of an image (a group of references):
	//   digests  the number of distinct digests, fewest first;
	//   digest   the smallest digest text, A to Z (empty = no digest, last);
	//   scan     the worst scan state of its references, best first: scanned, limited,
	//            pending, failed, skipped (so Desc lists the unscanned images first);
	//   findings the worst severity of its scanned digests (most severe first), then
	//            the number of findings, most first; images without a scan result last.
	// "actnow" is the number of act-now findings of its scanned digests, most first; "scanned" the latest
	// scan time of its digests, newest first when Desc (images never scanned last).
	// "findings" counts like the stored digest counts: findings assessed not affected
	// are not taken out, as they are for the numbers shown.
	Sort string
	Desc bool
}

// ContainerUse is one container running an image.
type ContainerUse struct {
	Host, Name, Compose, State string
	// StaleSince is set when the host has not reported a container list since this time: the container is
	// from the last list (RFC 3339).
	StaleSince string
}

// ContainerImageRef is one image reference and digest with the containers
// running it and its scan state.
type ContainerImageRef struct {
	Ref, Digest string
	// Local: an older version scanned the image from the package list of the host (the Digest is the content key
	// of that list, not a registry digest). Only stored data can still have such a reference.
	Local bool
	// Scan is ImageScanned, ImageLimited, ImagePending, ImageFailed,
	// ImageMissing or ImageSkipped; anything but ImageScanned is NOT clean (see Reason, Limits).
	Scan, Reason string
	Limits       []string
	// Severities and Total are valid for ImageScanned and ImageLimited. They count
	// the findings that are open on at least one container of this reference; a
	// finding with a current not_affected assessment for (host, image repository,
	// CVE) on EVERY container running it is not open and is counted in Assessed
	// instead. A finding assessed on some hosts only stays open here (prefer a
	// false alarm); the hosts' own pages show their assessed findings.
	Severities Severities
	Total      int
	Assessed   int
	// LangTotal counts the open findings in language packages inside the image. They are part of Total,
	// Severities and ActNow as well; this is the share of Total that is not an OS package.
	LangTotal int
	// ActNow counts, among the open findings (the Total), those that ask for an update now: a fix exists and
	// the CVE is on KEV, has an EPSS score at the floor, or is critical, or the tier is "now"; a maintainer
	// VEX statement that lowers a finding takes it out unless KEV or EPSS override (same rule as
	// HostStatus.ActNow). ScannedAt is the time of the last scan attempt of the digest (RFC 3339, "" = none).
	ActNow     int
	ScannedAt  string
	Containers int
	// StaleContainers counts the containers of this reference that are from a last known list.
	StaleContainers int
	Hosts           int
	Uses            []ContainerUse // at most MaxContainerUses
}

// ContainerImage is one image repository (reference without tag and digest).
type ContainerImage struct {
	Repo       string
	Refs       []ContainerImageRef // at most MaxContainerRefs
	MoreRefs   int
	Digests    int // distinct known digests: more than 1 = running in several builds
	Containers int
	Hosts      int
}

// ContainerInventory is the answer of ContainerInventoryScoped.
type ContainerInventory struct {
	Total  int // image groups matching (all pages)
	Images []ContainerImage
	// Hosts is the number of hosts in scope. NoDockerHosts have no current container list (not reported,
	// outdated, cut off) and no last known one either: nothing is shown for them, which never means
	// "no containers". StaleHosts have no current list, but their last known containers are in
	// the result, marked (see ContainerUse.StaleSince).
	Hosts, NoDockerHosts, StaleHosts int
	// Truncated: more container rows matched than are read (the result is incomplete).
	Truncated bool
}

// ImageRepo is the image reference without digest and tag.
func ImageRepo(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	if ref == "" {
		return "(unknown image)"
	}
	return ref
}

// ImageRefUnproven is the ok value of a container whose host has no successful scan of the
// digest through one of its own references: the stored results of the digest do not apply to it.
const ImageRefUnproven = -2

// RefUnprovenReason is the reason shown for ImageRefUnproven.
const RefUnprovenReason = "not covered: waiting for the first scan through the image reference of this host"

// imageScanState maps the stored scan facts of a container to the user-facing
// scan state (the single place of this logic, used by the host page and the
// fleet view). ok is image_scans.ok, -1 when there is no scan row, ImageRefUnproven when the
// digest has no successful scan through a reference of this host.
func imageScanState(skipReason, scanRef string, ok int, limits, errmsg string) (scan, reason string, lim []string) {
	switch {
	case skipReason != "" || scanRef == "":
		scan, reason = ImageSkipped, skipReason
		if reason == "" {
			reason = "no scan reference"
		}
	case ok == 1:
		scan = ImageScanned
		if limits != "" {
			scan, lim = ImageLimited, splitItems(limits)
			for _, l := range lim {
				reason += LimitText(l) + "; "
			}
			reason = strings.TrimSuffix(reason, "; ")
		}
	case ok == 0 && strings.HasPrefix(errmsg, NotInRegistryPrefix):
		scan, reason = ImageMissing, errmsg
	case ok == 0:
		scan, reason = ImageFailed, errmsg
	case ok == ImageRefUnproven:
		scan, reason = ImagePending, RefUnprovenReason
	default:
		scan, reason = ImagePending, "waiting for the first scan"
	}
	return scan, reason, lim
}

// ContainerInventoryScoped lists the containers of the hosts in sc grouped by
// image repository and, below that, by image reference and digest, with scan
// state and finding counts. Only hosts with a current container list are read;
// the others are counted.
func (s *Store) ContainerInventoryScoped(ctx context.Context, sc Scope, f ContainerFilter) (ContainerInventory, error) {
	var inv ContainerInventory
	okHosts, err := s.containerHostState(ctx, sc, &inv)
	if err != nil {
		return inv, err
	}

	q := strings.ToLower(strings.TrimSpace(f.Query))
	if r := []rune(q); len(r) > MaxContainerQueryRunes {
		q = string(r[:MaxContainerQueryRunes])
	}
	// The page of image groups is chosen in SQL (containerRepoPage): sorted over all groups, then cut. Only the
	// containers of the groups on the page are read. Without it (the tests switch it off, or the stored act-now
	// counts are not built) every container is read and the groups are sorted in Go.
	var pageRepos []string
	var pageArg any
	usePage := false
	if useContainerRepoSQL {
		var ok bool
		var err error
		if pageRepos, inv.Total, ok, err = s.containerRepoPage(ctx, okHosts, sc, q, f); err != nil {
			return inv, err
		} else if ok {
			usePage = true
			pageArg = jsonNames(pageRepos)
		}
	}
	type row struct {
		host, name, ref, digest, compose, state, scanRef, skip, stale string
		ok                                                            int
		limits, errmsg                                                string
	}
	rs, err := queryAll(ctx, s.db, `
SELECT c.host,c.name,c.image_ref,c.image_digest,c.compose_project,c.state,c.scan_ref,c.skip_reason,
  `+ctrScanOK+`, COALESCE(s.limits,''), `+ctrScanErr+`, c.stale_since
FROM containers c `+ctrScanJoin+`
WHERE c.host IN (SELECT value FROM json_each(?1)) AND `+hostScopeSQL("c.host", "?2")+`
  AND (?3='' OR instr(lower(c.name),?3)>0 OR instr(lower(c.image_ref),?3)>0 OR instr(lower(c.compose_project),?3)>0)
  AND (?5 IS NULL OR c.image_repo IN (SELECT value FROM json_each(?5)))
ORDER BY c.image_ref, c.image_digest, c.host, c.name LIMIT ?4`,
		func(r *sql.Rows, v *row) error {
			return r.Scan(&v.host, &v.name, &v.ref, &v.digest, &v.compose, &v.state, &v.scanRef, &v.skip, &v.ok, &v.limits, &v.errmsg, &v.stale)
		}, jsonNames(okHosts), sc.json(), q, containerRowCap+1, pageArg)
	if err != nil {
		return inv, err
	}
	if len(rs) > containerRowCap {
		rs, inv.Truncated = rs[:containerRowCap], true
	}

	type refKey struct{ ref, digest, scan string }
	type group struct {
		repo   string
		refs   map[refKey]*ContainerImageRef
		order  []refKey
		hosts  map[string]bool
		digest map[string]bool
		// scanned are the digests whose results apply (scanned or limited): only they feed the
		// sort metrics, so a digest that this scope has not proven does not move the order.
		scanned map[string]bool
		n       int
		scan    int // worst scan state rank
	}
	groups := map[string]*group{}
	refHosts := map[*ContainerImageRef]map[string]bool{}
	// refPairs are the (host, image repository) pairs of the containers of a
	// reference, for the assessments ("" = cannot be assessed).
	refPairs := map[*ContainerImageRef]map[[2]string]bool{}
	for _, r := range rs {
		repo := ImageRepo(r.ref)
		g := groups[repo]
		if g == nil {
			g = &group{repo: repo, refs: map[refKey]*ContainerImageRef{}, hosts: map[string]bool{}, digest: map[string]bool{}, scanned: map[string]bool{}}
			groups[repo] = g
		}
		scan, reason, lim := imageScanState(r.skip, r.scanRef, r.ok, r.limits, r.errmsg)
		k := refKey{r.ref, r.digest, scan}
		ir := g.refs[k]
		if ir == nil {
			ir = &ContainerImageRef{Ref: r.ref, Digest: r.digest, Scan: scan, Reason: reason, Limits: lim, Local: images.IsLocalScanRef(r.scanRef)}
			g.refs[k] = ir
			g.order = append(g.order, k)
			refHosts[ir] = map[string]bool{}
			refPairs[ir] = map[[2]string]bool{}
		}
		refPairs[ir][[2]string{r.host, ImageRepoOfScanRef(r.scanRef)}] = true
		ir.Containers++
		if r.stale != "" {
			ir.StaleContainers++
		}
		if !refHosts[ir][r.host] {
			refHosts[ir][r.host] = true
			ir.Hosts++
		}
		if len(ir.Uses) < MaxContainerUses {
			ir.Uses = append(ir.Uses, ContainerUse{Host: r.host, Name: r.name, Compose: r.compose, State: r.state, StaleSince: r.stale})
		}
		g.hosts[r.host] = true
		g.scan = max(g.scan, scanRank(scan))
		if r.digest != "" {
			g.digest[r.digest] = true
		}
		if r.digest != "" && (scan == ImageScanned || scan == ImageLimited) {
			g.scanned[r.digest] = true
		}
		g.n++
	}
	repos := make([]string, 0, len(groups))
	for r := range groups {
		repos = append(repos, r)
	}
	sort.Strings(repos)
	lo, hi := 0, 0
	desc := f.Desc
	if usePage {
		repos = slices.DeleteFunc(slices.Clone(pageRepos), func(r string) bool { return groups[r] == nil })
		hi = len(repos)
	} else {
		var metric func(g *group) int
		switch f.Sort {
		case "containers":
			metric = func(g *group) int { return g.n }
		case "hosts":
			metric = func(g *group) int { return len(g.hosts) }
		case "digests":
			metric = func(g *group) int { return len(g.digest) }
		case "actnow":
			an, err := s.imageActNowCounts(ctx, groups2digests(groups, func(g *group) map[string]bool { return g.scanned }))
			if err != nil {
				return inv, err
			}
			metric = func(g *group) int { return sumOver(g.scanned, an) }
		case "scanned":
			at, err := s.imageScannedAt(ctx, groups2digests(groups, func(g *group) map[string]bool { return g.scanned }))
			if err != nil {
				return inv, err
			}
			metric = func(g *group) int {
				m := 0
				for d := range g.scanned {
					if t, err := time.Parse(time.RFC3339Nano, at[d]); err == nil {
						m = max(m, int(t.Unix()))
					}
				}
				return m
			}
		}
		if f.Sort == "findings" {
			fm, err := s.imageFindingMetric(ctx, groups2digests(groups, func(g *group) map[string]bool { return g.scanned }))
			if err != nil {
				return inv, err
			}
			metric = func(g *group) int {
				worst, n := 5, 0 // 5 = no scan result: after every severity
				for d := range g.scanned {
					if m, ok := fm[d]; ok {
						worst, n = min(worst, m[0]), n+m[1]
					}
				}
				return (5-worst)*1_000_000_000 + min(n, 999_999_999) // more severe, then more findings, is larger
			}
		}
		if f.Sort == "scan" {
			metric = func(g *group) int { return g.scan }
		}
		if f.Sort == "digest" {
			metric = nil
			first := func(g *group) string {
				m := ""
				for d := range g.digest {
					if m == "" || d < m {
						m = d
					}
				}
				return m
			}
			sort.SliceStable(repos, func(i, j int) bool {
				a, b := first(groups[repos[i]]), first(groups[repos[j]])
				if a != b {
					if a == "" || b == "" { // no digest: last in both directions
						return b == ""
					}
					return (a < b) != desc
				}
				return repos[i] < repos[j]
			})
		}
		if f.Sort != "digest" {
			sort.SliceStable(repos, func(i, j int) bool {
				a, b := repos[i], repos[j]
				if metric != nil {
					if ma, mb := metric(groups[a]), metric(groups[b]); ma != mb {
						return (ma < mb) != desc
					}
					return a < b
				}
				if desc {
					return a > b
				}
				return a < b
			})
		}
		inv.Total = len(repos)
		limit := f.Limit
		if limit < 1 || limit > MaxContainerImagesPageSize {
			limit = MaxContainerImagesPage
		}
		lo = min(max(f.Offset, 0), len(repos))
		hi = min(lo+limit, len(repos))
	}

	var digests []string
	pairsFor := map[[2]int]map[[2]string]bool{} // by image and reference index
	for _, repo := range repos[lo:hi] {
		g := groups[repo]
		ci := ContainerImage{Repo: repo, Digests: len(g.digest), Containers: g.n, Hosts: len(g.hosts)}
		for i, k := range g.order {
			if i >= MaxContainerRefs {
				ci.MoreRefs = len(g.order) - i
				break
			}
			ci.Refs = append(ci.Refs, *g.refs[k])
			pairsFor[[2]int{len(inv.Images), len(ci.Refs) - 1}] = refPairs[g.refs[k]]
			if k.scan == ImageScanned || k.scan == ImageLimited {
				digests = append(digests, k.digest)
			}
		}
		inv.Images = append(inv.Images, ci)
	}
	if len(digests) == 0 {
		return inv, nil
	}
	cur, err := s.currentImageAssessments(ctx, sc, "")
	if err != nil {
		return inv, err
	}
	// A reference that no active assessment touches is counted from the stored numbers of its digest
	// (digest_counts, digest_act, the partial index of the language rows). The others read their findings.
	stored := useContainerCountsStored && s.digestStoreOK(ctx)
	assessedPair := map[[2]string]bool{}
	for k, a := range cur {
		if a != nil && a.Active {
			assessedPair[[2]string{k[0], k[1]}] = true
		}
	}
	fast := func(i, j int) bool {
		if !stored {
			return false
		}
		for p := range pairsFor[[2]int{i, j}] {
			if assessedPair[p] {
				return false
			}
		}
		return true
	}
	var slowDigests, fastDigests []string
	for i := range inv.Images {
		for j := range inv.Images[i].Refs {
			r := inv.Images[i].Refs[j]
			if r.Scan != ImageScanned && r.Scan != ImageLimited {
				continue
			}
			if fast(i, j) {
				fastDigests = append(fastDigests, r.Digest)
			} else {
				slowDigests = append(slowDigests, r.Digest)
			}
		}
	}
	type frow struct {
		vuln, sev string
		act, lang bool
	}
	byDigest := map[string][]frow{}
	if len(slowDigests) > 0 {
		type drow struct {
			digest string
			frow
		}
		frs, err := queryAll(ctx, s.db, `SELECT digest, vuln_id, severity, ecosystem<>'deb', `+imageActSQL(s.thirdEPSSFloor())+` FROM image_findings f WHERE digest IN (SELECT value FROM json_each(?1))`, // #nosec G202 -- constant SQL fragments, the floor is a formatted number
			func(r *sql.Rows, d *drow) error { return r.Scan(&d.digest, &d.vuln, &d.sev, &d.lang, &d.act) }, jsonNames(slowDigests))
		if err != nil {
			return inv, err
		}
		for _, d := range frs {
			byDigest[d.digest] = append(byDigest[d.digest], d.frow)
		}
	}
	type stat struct {
		sev        map[string]int
		act, langN int
	}
	stats := map[string]*stat{}
	if len(fastDigests) > 0 {
		dj := jsonNames(fastDigests)
		for _, d := range fastDigests {
			stats[d] = &stat{sev: map[string]int{}}
		}
		type kv struct {
			d, k string
			n    int
		}
		sevs, err := queryAll(ctx, s.db, `SELECT digest, severity, SUM(n) FROM digest_counts WHERE digest IN (SELECT value FROM json_each(?1)) GROUP BY digest, severity`,
			func(r *sql.Rows, v *kv) error { return r.Scan(&v.d, &v.k, &v.n) }, dj)
		if err != nil {
			return inv, err
		}
		for _, v := range sevs {
			stats[v.d].sev[v.k] += v.n
		}
		acts, err := queryAll(ctx, s.db, `SELECT d.digest, '', d.n FROM digest_act d JOIN image_scans i ON i.digest=d.digest AND i.ok=1 WHERE d.digest IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, v *kv) error { return r.Scan(&v.d, &v.k, &v.n) }, dj)
		if err != nil {
			return inv, err
		}
		for _, v := range acts {
			stats[v.d].act = v.n
		}
		langs, err := queryAll(ctx, s.db, `SELECT digest, '', COUNT(*) FROM image_findings WHERE digest IN (SELECT value FROM json_each(?1)) AND ecosystem<>'deb' GROUP BY digest`,
			func(r *sql.Rows, v *kv) error { return r.Scan(&v.d, &v.k, &v.n) }, dj)
		if err != nil {
			return inv, err
		}
		for _, v := range langs {
			stats[v.d].langN = v.n
		}
		digestActHits.Add(1)
	}
	for i := range inv.Images {
		for j := range inv.Images[i].Refs {
			r := &inv.Images[i].Refs[j]
			if r.Scan != ImageScanned && r.Scan != ImageLimited {
				continue
			}
			if fast(i, j) {
				st := stats[r.Digest]
				for sev, n := range st.sev {
					r.Total += n
					r.Severities.Add(sev, n)
				}
				r.ActNow, r.LangTotal = st.act, st.langN
				continue
			}
			for _, f := range byDigest[r.Digest] {
				if allAssessed(pairsFor[[2]int{i, j}], cur, f.vuln) {
					r.Assessed++
					continue
				}
				r.Total++
				if f.lang {
					r.LangTotal++
				}
				r.Severities.Add(f.sev, 1)
				if f.act {
					r.ActNow++
				}
			}
		}
	}
	at, err := s.imageScannedAt(ctx, digests)
	if err != nil {
		return inv, err
	}
	for i := range inv.Images {
		for j := range inv.Images[i].Refs {
			inv.Images[i].Refs[j].ScannedAt = at[inv.Images[i].Refs[j].Digest]
		}
	}
	return inv, nil
}

// allAssessed: every (host, repository) pair has a current, unexpired
// not_affected assessment of vuln. A pair without a repository, and an empty
// set of pairs, are never assessed.
func allAssessed(pairs map[[2]string]bool, cur map[[3]string]*Assessment, vuln string) bool {
	if len(pairs) == 0 {
		return false
	}
	for p := range pairs {
		a := cur[[3]string{p[0], p[1], vuln}]
		if p[1] == "" || a == nil || !a.Active {
			return false
		}
	}
	return true
}

// scanRank orders the scan states of an image, best first.
func scanRank(scan string) int {
	switch scan {
	case ImageScanned:
		return 0
	case ImageLimited:
		return 1
	case ImagePending:
		return 2
	case ImageFailed:
		return 3
	case ImageMissing:
		return 4
	}
	return 5 // skipped
}

// groups2digests is the sorted set of the digests of all groups.
func groups2digests[G any](groups map[string]G, digests func(G) map[string]bool) []string {
	set := map[string]bool{}
	for _, g := range groups {
		for d := range digests(g) {
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// imageFindingMetric reads the worst severity rank (0 = critical) and the number of
// findings of each digest that has a successful scan (digest_counts).
func (s *Store) imageFindingMetric(ctx context.Context, digests []string) (map[string][2]int, error) {
	out := map[string][2]int{}
	if len(digests) == 0 {
		return out, nil
	}
	type r struct {
		d    string
		w, n int
	}
	rs, err := queryAll(ctx, s.db, `SELECT digest, MIN(sevrank), SUM(n) FROM digest_counts WHERE digest IN (SELECT value FROM json_each(?1)) GROUP BY digest`,
		func(rw *sql.Rows, x *r) error { return rw.Scan(&x.d, &x.w, &x.n) }, jsonNames(digests))
	if err != nil {
		return nil, err
	}
	for _, x := range rs {
		out[x.d] = [2]int{x.w, x.n}
	}
	return out, nil
}

// imageActSQL is the SQL condition (a 0/1 column of image_findings f) "this finding asks for an update now": the
// image half of actNowSQL, without the assessments (the callers apply those).
func imageActSQL(floor float64) string {
	act := actSetSQL(floor)
	return `(f.hasfix=1 AND (f.sevrank=0 OR f.tier_rank=0 OR f.vuln_id IN (` + act + `))
 AND NOT (f.vex_status IN ('not_affected','fixed') AND f.vuln_id NOT IN (` + act + `)))`
}

// useDigestActStore lets the tests switch the stored per-digest counts off.
var useDigestActStore = true

// digestActHits counts the reads that used digest_act (the tests check that the stored path ran).
var digestActHits atomic.Int64

// imageActNowCounts is the number of act-now findings (no assessments applied) of each scanned digest.
func (s *Store) imageActNowCounts(ctx context.Context, digests []string) (map[string]int, error) {
	out := map[string]int{}
	if len(digests) == 0 {
		return out, nil
	}
	type r struct {
		d string
		n int
	}
	// the stored count of each digest (digest_act, kept with every scan and feed write) when the aggregates are
	// built; else the count from the findings
	q := `SELECT f.digest, COUNT(*) FROM image_findings f JOIN image_scans s ON s.digest=f.digest AND s.ok=1
 WHERE f.digest IN (SELECT value FROM json_each(?1)) AND ` + imageActSQL(s.thirdEPSSFloor()) + ` GROUP BY f.digest` // #nosec G202 -- constant SQL fragments, the floor is a formatted number
	if useDigestActStore && s.txq == nil {
		var v string
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT v FROM summary_state WHERE k='funnel'),'')`).Scan(&v); err == nil && v == "ok" {
			digestActHits.Add(1)
			q = `SELECT d.digest, d.n FROM digest_act d JOIN image_scans s ON s.digest=d.digest AND s.ok=1 WHERE d.digest IN (SELECT value FROM json_each(?1))`
		}
	}
	rs, err := queryAll(ctx, s.db, q,
		func(rw *sql.Rows, x *r) error { return rw.Scan(&x.d, &x.n) }, jsonNames(digests))
	if err != nil {
		return nil, err
	}
	for _, x := range rs {
		out[x.d] = x.n
	}
	return out, nil
}

// imageScannedAt is the time of the last scan attempt of each digest that has a scan row.
func (s *Store) imageScannedAt(ctx context.Context, digests []string) (map[string]string, error) {
	out := map[string]string{}
	if len(digests) == 0 {
		return out, nil
	}
	type r struct{ d, at string }
	rs, err := queryAll(ctx, s.db, `SELECT digest, scanned_at FROM image_scans WHERE digest IN (SELECT value FROM json_each(?1))`,
		func(rw *sql.Rows, x *r) error { return rw.Scan(&x.d, &x.at) }, jsonNames(digests))
	if err != nil {
		return nil, err
	}
	for _, x := range rs {
		out[x.d] = x.at
	}
	return out, nil
}

// sumOver adds m over the keys of set.
func sumOver(set map[string]bool, m map[string]int) int {
	n := 0
	for k := range set {
		n += m[k]
	}
	return n
}

// containerHostState fills the host counts of inv (Hosts, NoDockerHosts, StaleHosts) for the hosts in sc and
// returns the hosts whose containers are read: every host in scope, because the last known containers of a
// host without a current list are shown too.
func (s *Store) containerHostState(ctx context.Context, sc Scope, inv *ContainerInventory) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT h.name, h.docker_state, h.truncated_items, h.stale_items, h.packages_at, h.updated_at, `+itemClocksSQL+`
FROM hosts h WHERE `+hostScopeSQL("h.name", "?1")+` ORDER BY h.name`, sc.json()) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	var okHosts, noList []string
	for rows.Next() {
		var name, docker, trunc, stale, pkgsAt, upd, clocks string
		if err := rows.Scan(&name, &docker, &trunc, &stale, &pkgsAt, &upd, &clocks); err != nil {
			_ = rows.Close()
			return nil, err
		}
		inv.Hosts++
		st := ageStale(splitItems(stale), pkgsAt, upd, clocks, s.now())
		okHosts = append(okHosts, name) // the last known containers of a host without a current list are shown too
		if docker != StateOK || slices.Contains(splitItems(trunc), keyDocker) || slices.Contains(st, keyDocker) {
			noList = append(noList, name)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	if len(noList) > 0 {
		have, err := queryAll(ctx, s.db, `SELECT DISTINCT host FROM containers WHERE host IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, h *string) error { return r.Scan(h) }, jsonNames(noList))
		if err != nil {
			return nil, err
		}
		inv.StaleHosts = len(have)
		inv.NoDockerHosts = len(noList) - len(have)
	}

	return okHosts, nil
}
