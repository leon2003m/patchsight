package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// The image units of level 1 of the /vulns funnel.
//
// A container finding has no package update: its fix is a newer image. Level 1 counts
// the action, not the finding, so the container side of level 1 is one unit per image
// digest: "update image X". A unit lists the containers that run the digest and the
// act-now CVEs that a new image would fix. Act-now means the same as for host units:
// tier now, CISA KEV, or EPSS at the floor, and a fixed version exists. The numbers of a digest
// are stored (funnel_images, migration 0110) and the page joins them with the containers of
// its scope. A digest that holds a finding with an exception (assessed, or lowered by VEX) is
// recomputed from its findings for that request. A finding that a person assessed as not affected is not in a unit. A
// finding that the maintainer VEX statement lowered is in a unit only when its CVE is on KEV
// or has a high EPSS score (KEV and EPSS win over the statement). Every finding of a unit
// stays reachable: unit, then container (a detail page of its host), then its findings.

// FunnelCtr is one container of an image unit.
type FunnelCtr struct {
	Host, Name, State string
	// Stale: the host has not reported a container list for a while; the container is from the
	// last known list. It is still counted (a list that is not reported is not "fixed").
	Stale bool
}

// FunnelImage is one image digest with act-now findings that a new image fixes.
type FunnelImage struct {
	Digest string
	// Ref is the image reference of one container of the unit (a repository name, a tag).
	Ref string
	// Containers lists the containers that run the digest and hold at least one counted finding.
	Containers []FunnelCtr
	// Hosts is the number of distinct hosts of Containers.
	Hosts int
	// CVEs is the number of distinct act-now CVEs that a new image fixes; Findings the
	// number of image findings behind them (one per package and CVE); KEV how many of the
	// CVEs are on the CISA KEV list.
	CVEs, Findings, KEV int
	// Worst is the worst severity among them.
	Worst string
}

// WorstRank is the order of Worst for a sort (0 is the most severe).
func (u FunnelImage) WorstRank() int { return rankOf(severityRank, u.Worst) }

// StaleCtrs counts the containers of the unit that are from a last known list.
func (u FunnelImage) StaleCtrs() int {
	n := 0
	for _, c := range u.Containers {
		if c.Stale {
			n++
		}
	}
	return n
}

// imgUnit is one image digest of the filter with its counted containers.
type imgUnit struct {
	digest                   string
	ncve, nfind, nkev, worst int
	ctr                      []int // indexes into the edges of the digest; nil: all of them
	nctr                     int
}

// funnelImageUnitsSQL selects the unit rows (digest, ncve, nfind, nkev, worst) of the findings
// that match where (a condition on the alias i of image_findings), by the findings that are
// act-now: tier now, or a CVE of the act set (KEV, EPSS at the floor). floor is the EPSS floor.
func funnelImageUnitsSQL(where string, floor float64) string {
	fl := strconv.FormatFloat(floor, 'g', -1, 64)
	return `WITH act(cve) AS MATERIALIZED (SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=` + fl + `),
r AS (
 SELECT i.digest d,i.vuln_id v,i.sevrank s FROM image_findings i INDEXED BY image_findings_order WHERE ` + where + ` AND i.tier_rank=0 AND i.fixed_version<>''
 UNION ALL
 SELECT i.digest,i.vuln_id,i.sevrank FROM act CROSS JOIN image_findings i INDEXED BY image_findings_vuln ON i.vuln_id=act.cve WHERE ` + where + ` AND i.tier_rank<>0 AND i.fixed_version<>'')
SELECT d,COUNT(DISTINCT v),COUNT(*),COUNT(DISTINCT CASE WHEN v IN (SELECT cve FROM kev) THEN v END),MIN(s) FROM r GROUP BY d` // #nosec G202 -- where is a constant fragment, the floor a formatted number
}

// funnelImageDigestSQL is funnelImageUnitsSQL for the one digest ?1: it reads the findings of the
// digest and looks each CVE up in the act set, instead of walking the act set.
func funnelImageDigestSQL(floor float64) string {
	fl := strconv.FormatFloat(floor, 'g', -1, 64)
	return `SELECT d,COUNT(DISTINCT v),COUNT(*),COUNT(DISTINCT CASE WHEN v IN (SELECT cve FROM kev) THEN v END),MIN(s) FROM (
 SELECT i.digest d,i.vuln_id v,i.sevrank s FROM image_findings i WHERE i.digest=?1 AND i.fixed_version<>''
 AND (i.tier_rank=0 OR i.vuln_id IN (SELECT cve FROM kev) OR i.vuln_id IN (SELECT cve FROM epss WHERE score>0 AND score>=` + fl + `))) GROUP BY d` // #nosec G202 -- the floor is a formatted number
}

// rebuildFunnelImages rewrites every row of funnel_images from the findings.
func (s *Store) rebuildFunnelImages(ctx context.Context, tx *sql.Tx, floor float64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_images`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO funnel_images(digest,ncve,nfind,nkev,worst) `+funnelImageUnitsSQL("1=1", floor)); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	return s.rebuildDigestAct(ctx, tx, floor)
}

// refreshFunnelImagesOfCVEs rewrites the rows of the digests that hold a finding with a fix of one
// of the CVEs (the CVEs that entered or left the act set after a feed write). When most digests are hit one
// full pass is cheaper.
func (s *Store) refreshFunnelImagesOfCVEs(ctx context.Context, tx *sql.Tx, cves []string, floor float64) error {
	cj, _ := json.Marshal(cves)
	digests, err := queryAllTx(ctx, tx, `SELECT DISTINCT digest FROM image_findings WHERE fixed_version<>'' AND vuln_id IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, d *string) error { return r.Scan(d) }, string(cj))
	if err != nil || len(digests) == 0 {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_scans`).Scan(&n); err != nil {
		return err
	}
	if len(digests)*3 > n {
		return s.rebuildFunnelImages(ctx, tx, floor)
	}
	for _, d := range digests {
		if err := s.refreshFunnelImage(ctx, tx, d); err != nil {
			return err
		}
	}
	return nil
}

// refreshFunnelImage rewrites the row of one digest (after its findings changed).
func (s *Store) refreshFunnelImage(ctx context.Context, tx *sql.Tx, digest string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_images WHERE digest=?1`, digest); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO funnel_images(digest,ncve,nfind,nkev,worst) `+funnelImageDigestSQL(s.thirdEPSSFloor()), digest); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	return s.refreshDigestAct(ctx, tx, digest)
}

// verifyFunnelImages recomputes funnel_images from the findings and compares.
func (s *Store) verifyFunnelImages(ctx context.Context, tx *sql.Tx, cmp func(name, cols, a, b string) error) error {
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_funnel_images AS SELECT * FROM (SELECT digest,ncve,nfind,nkev,worst FROM funnel_images WHERE 0) UNION ALL SELECT * FROM (`+funnelImageUnitsSQL("1=1", s.thirdEPSSFloor())+`)`); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	if err := cmp("funnel_images", "digest,ncve,nfind,nkev,worst", "funnel_images", "chk_funnel_images"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE chk_funnel_images`); err != nil {
		return err
	}
	return s.verifyDigestAct(ctx, tx, cmp)
}

// imgEx is an exception pair of a container finding: kept is false for an assessed one.
type imgEx struct{ kept bool }

// liveImageUnits computes the units of the given digests from their findings, with the
// exceptions applied: exIf holds the exception pairs by image finding.
func (s *Store) liveImageUnits(ctx context.Context, digests []string, edges map[string][]ctrRef, exIf map[int64]map[pairKey]imgEx) (map[string]*imgUnit, error) {
	type frow struct {
		digest, vuln string
		ifid         int64
		sev          int
		act          bool
	}
	cols := `i.digest,i.rowid,i.vuln_id,i.sevrank`
	rows, err := queryAll(ctx, s.q(), `WITH act(cve) AS MATERIALIZED (SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=?2),
d(digest) AS MATERIALIZED (SELECT value FROM json_each(?1))
SELECT `+cols+`,i.vuln_id IN (SELECT cve FROM act) FROM image_findings i INDEXED BY image_findings_order WHERE i.digest IN (SELECT digest FROM d) AND i.tier_rank=0 AND i.fixed_version<>''
UNION ALL
SELECT `+cols+`,1 FROM act CROSS JOIN image_findings i INDEXED BY image_findings_vuln ON i.vuln_id=act.cve WHERE i.tier_rank<>0 AND i.fixed_version<>'' AND i.digest IN (SELECT digest FROM d)`,
		func(r *sql.Rows, x *frow) error { return r.Scan(&x.digest, &x.ifid, &x.vuln, &x.sev, &x.act) },
		jsonNames(digests), s.thirdEPSSFloor())
	if err != nil {
		return nil, err
	}
	kev := map[string]bool{}
	if len(rows) > 0 {
		ids := map[string]bool{}
		for _, r := range rows {
			ids[r.vuln] = true
		}
		ks, err := queryAll(ctx, s.q(), `SELECT cve FROM kev WHERE cve IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, x *string) error { return r.Scan(x) }, jsonNames(setKeys(ids)))
		if err != nil {
			return nil, err
		}
		for _, k := range ks {
			kev[k] = true
		}
	}
	type acc struct {
		cves     map[string]int
		findings int
		ctr      []bool
	}
	accs := map[string]*acc{}
	for _, r := range rows {
		cts := edges[r.digest]
		a := accs[r.digest]
		if a == nil {
			a = &acc{cves: map[string]int{}, ctr: make([]bool, len(cts))}
			accs[r.digest] = a
		}
		counted := false
		if m := exIf[r.ifid]; m == nil {
			for i := range a.ctr {
				a.ctr[i] = true
			}
			counted = len(cts) > 0
		} else {
			for i, c := range cts {
				if e, hit := m[pairKey{c.host, c.name, r.ifid}]; hit && (!e.kept || !r.act) {
					continue // assessed, or lowered without a KEV or EPSS reason
				}
				a.ctr[i], counted = true, true
			}
		}
		if !counted {
			continue
		}
		a.findings++
		if old, ok := a.cves[r.vuln]; !ok || r.sev < old {
			a.cves[r.vuln] = r.sev
		}
	}
	out := map[string]*imgUnit{}
	for d, a := range accs {
		if len(a.cves) == 0 {
			continue
		}
		u := &imgUnit{digest: d, ncve: len(a.cves), nfind: a.findings, worst: 4}
		for id, sev := range a.cves {
			u.worst = min(u.worst, sev)
			if kev[id] {
				u.nkev++
			}
		}
		for i, c := range a.ctr {
			if c {
				u.ctr = append(u.ctr, i)
			}
		}
		u.nctr = len(u.ctr)
		if u.nctr == 0 {
			continue
		}
		out[d] = u
	}
	return out, nil
}

// imageUnits is the units of the filter, most urgent first: the stored rows of the digests in
// the scope, with the digests that hold an exception recomputed. edges are the containers of the scope.
func (s *Store) imageUnits(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool) ([]*imgUnit, map[string][]ctrRef, error) {
	return s.imageUnitsMode(ctx, f, exc, act, false)
}

// imageUnitsMode is imageUnits; allLive computes every digest from its findings (the reference
// that a test compares the stored rows with).
func (s *Store) imageUnitsMode(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, allLive bool) ([]*imgUnit, map[string][]ctrRef, error) {
	if f.Location == LocHost || f.Fix == FixParked {
		return nil, nil, nil
	}
	edges, err := s.scopedEdges(ctx, f, nil)
	if err != nil || len(edges) == 0 {
		return nil, nil, err
	}
	if s.funnelStale() {
		allLive = true // funnel_images is not built yet (OpenLazy): compute every digest from its findings
	}
	var stored []imgUnit
	if !allLive {
		if stored, err = queryAll(ctx, s.q(), `SELECT digest,ncve,nfind,nkev,worst FROM funnel_images WHERE digest IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, u *imgUnit) error { return r.Scan(&u.digest, &u.ncve, &u.nfind, &u.nkev, &u.worst) }, digestsOf(edges)); err != nil {
			return nil, nil, err
		}
	}
	// the exception pairs that can be in a unit: a fix exists, and the finding is tier now or its CVE is act-now
	var ctrDigest map[[2]string]string
	exIf := map[int64]map[pairKey]imgEx{}
	affected := map[string]bool{}
	for i := range exc {
		e := &exc[i]
		if e.loc != 1 || !e.hasFix || !(e.baseTier == 0 || act[e.vuln]) {
			continue
		}
		if ctrDigest == nil {
			ctrDigest = make(map[[2]string]string)
			for d, cs := range edges {
				for _, c := range cs {
					ctrDigest[[2]string{c.host, c.name}] = d
				}
			}
		}
		d, ok := ctrDigest[[2]string{e.pk.host, e.pk.cont}]
		if !ok {
			continue
		}
		affected[d] = true
		m := exIf[e.pk.ifid]
		if m == nil {
			m = map[pairKey]imgEx{}
			exIf[e.pk.ifid] = m
		}
		m[e.pk] = imgEx{e.kept}
	}
	if allLive {
		for d := range edges {
			affected[d] = true
		}
	}
	var live map[string]*imgUnit
	if len(affected) > 0 {
		if live, err = s.liveImageUnits(ctx, setKeys(affected), edges, exIf); err != nil {
			return nil, nil, err
		}
	}
	var out []*imgUnit
	for i := range stored {
		u := &stored[i]
		if affected[u.digest] {
			continue
		}
		u.nctr = len(edges[u.digest])
		out = append(out, u)
	}
	for _, u := range live {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b *imgUnit) int {
		if c := a.worst - b.worst; c != 0 {
			return c
		}
		if c := b.ncve - a.ncve; c != 0 {
			return c
		}
		return strings.Compare(a.digest, b.digest)
	})
	return out, edges, nil
}

// ctrsOf is the counted containers of the unit.
func (u *imgUnit) ctrsOf(edges map[string][]ctrRef) []ctrRef {
	cts := edges[u.digest]
	if u.ctr == nil {
		return cts
	}
	out := make([]ctrRef, len(u.ctr))
	for i, j := range u.ctr {
		out[i] = cts[j]
	}
	return out
}

// FunnelImageTotals are the exact counts of all image units of a filter.
type FunnelImageTotals struct{ Units, Containers, Hosts, CVEs int }

// funnelImages reads the image units of the filter (host, hosts, scope; a filter with the
// location "host" has none): the counts of all units, and the details (containers,
// reference) of the first limit units. act is the act-now CVE set.
func (s *Store) funnelImages(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, limit int, pg FunnelPage) (list []FunnelImage, total FunnelImageTotals, err error) {
	units, edges, err := s.imageUnits(ctx, f, exc, act)
	if err != nil || len(units) == 0 {
		return nil, total, err
	}
	hosts := map[string]bool{}
	for _, u := range units {
		total.Containers += u.nctr
		total.CVEs += u.ncve
		for _, c := range u.ctrsOf(edges) {
			hosts[c.host] = true
		}
	}
	total.Units, total.Hosts = len(units), len(hosts)
	if limit > 0 && len(units) > limit && pg.Limit == 0 { // a page of another sort needs the reference of every unit
		units = units[:limit]
	}
	digests := make([]string, len(units))
	for i, u := range units {
		digests[i] = u.digest
	}
	type cinfo struct {
		ref, state string
		stale      bool
	}
	infos := map[[2]string]cinfo{}
	cs, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,state,stale_since<>'' FROM containers WHERE image_digest IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *struct {
			host, name string
			c          cinfo
		}) error {
			return r.Scan(&x.host, &x.name, &x.c.ref, &x.c.state, &x.c.stale)
		}, jsonNames(digests))
	if err != nil {
		return nil, total, err
	}
	for _, c := range cs {
		infos[[2]string{c.host, c.name}] = c.c
	}
	for _, u := range units {
		fu := FunnelImage{Digest: u.digest, CVEs: u.ncve, Findings: u.nfind, KEV: u.nkev, Worst: severityOf(u.worst)}
		hs := map[string]bool{}
		for _, c := range u.ctrsOf(edges) {
			in := infos[[2]string{c.host, c.name}]
			if fu.Ref == "" || (in.ref != "" && in.ref < fu.Ref) {
				fu.Ref = in.ref
			}
			fu.Containers = append(fu.Containers, FunnelCtr{Host: c.host, Name: c.name, State: in.state, Stale: in.stale})
			hs[c.host] = true
		}
		fu.Hosts = len(hs)
		list = append(list, fu)
	}
	slices.SortFunc(list, func(a, b FunnelImage) int {
		if c := a.WorstRank() - b.WorstRank(); c != 0 {
			return c
		}
		if c := b.CVEs - a.CVEs; c != 0 {
			return c
		}
		if c := strings.Compare(a.Ref, b.Ref); c != 0 {
			return c
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	if pg.Limit > 0 {
		list = pageImages(list, pg)
	}
	return list, total, nil
}

// pageImages sorts the whole urgency-ordered image list by the key of the page (stable: ties keep the urgency
// order) and cuts the page. It changes list.
func pageImages(list []FunnelImage, pg FunnelPage) []FunnelImage {
	slices.SortStableFunc(list, func(a, b FunnelImage) int {
		var c int
		switch pg.Sort {
		case "image":
			c = strings.Compare(a.Ref, b.Ref)
		case "containers":
			c = len(a.Containers) - len(b.Containers)
		case "cves":
			c = a.CVEs - b.CVEs
		case "findings":
			c = a.Findings - b.Findings
		case "worst":
			c = a.WorstRank() - b.WorstRank()
		}
		if pg.Desc {
			c = -c
		}
		return c
	})
	return cutPage(list, pg)
}

// funnelImageCtrs is the set of (host, container) of the image units of f: the containers
// that list_fix_actions marks do_now.
func (s *Store) funnelImageCtrs(ctx context.Context, sc Scope, f CombinedFilter) (map[[2]string]bool, error) {
	ff := funnelFilter(f)
	ff.scope = sc
	var exc []excRow
	var act map[string]bool
	var eg goAll
	eg.Go(func() (err error) {
		_, exc, _, err = s.listCombinedPage(ctx, sc, ff, 0, 0)
		return err
	})
	eg.Go(func() (err error) {
		act, err = s.actCVEs(ctx)
		return err
	})
	if err := eg.Wait(); err != nil {
		return nil, err
	}
	units, edges, err := s.imageUnits(ctx, ff, exc, act)
	if err != nil {
		return nil, err
	}
	out := map[[2]string]bool{}
	for _, u := range units {
		for _, c := range u.ctrsOf(edges) {
			out[[2]string{c.host, c.name}] = true
		}
	}
	return out, nil
}
