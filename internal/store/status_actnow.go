package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// HostStatus.ActNow: the open findings of a host that ask for an update now.
//
// One finding counts when a fix exists AND at least one of these is true:
//
//   - the CVE is on the CISA KEV list;
//   - its EPSS score is at or above the floor (Store.thirdEPSSFloor, the same floor as the
//     act-now tier of /vulns, see ActNowCVE and actSetSQL);
//   - the severity is CRITICAL;
//   - the tier is "now" (the tier test of ActNowCVE).
//
// The unit is the one of the other counts: one per CVE per source package build for the host
// OS, one per container and finding for a successfully scanned container image. A current
// not_affected assessment takes a finding out. For an image finding a maintainer VEX statement
// that lowers it takes it out too, unless KEV or the EPSS floor override it (as in the funnel).
// A fix that a proposal plans but nobody installed still counts. Parked findings have no fix and
// so never count.
//
// It is computed at read time (hostActNow) from the finding group counts, the stored per-image counts
// (digest_act) and the assessments, so an assessment that expires or a KEV/EPSS feed write shows at once.

// actNowGroupWhere is the condition of one finding group g of the host findings; act is the
// SELECT of the CVE ids that are on KEV or at the EPSS floor. ?1 is nowStr().
func actNowGroupWhere(act string) string {
	return `g.hasfix=1 AND (g.sevrank=0 OR g.tier_rank=0 OR g.vuln_id IN (` + act + `))
 AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.image='' AND a.vuln_id=g.vuln_id AND a.state='not_affected' AND a.expires_at>?1
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`
}

// HostActNowVulnsScoped returns the CVE ids of host that count in HostStatus.ActNow (host
// findings, not container images).
func (s *Store) HostActNowVulnsScoped(ctx context.Context, sc Scope, host string) (map[string]bool, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	act := actNowSet(s.thirdEPSSFloor())
	ids, err := queryAll(ctx, s.q(), `SELECT DISTINCT g.vuln_id FROM finding_groups g WHERE g.host=?2 AND `+actNowGroupWhere(act),
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, s.nowStr(), host) // #nosec G202 -- constant fragments, every value is bound
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m, err
}

// actNowImageFrom joins a container to the findings of its successfully scanned image.
const actNowImageFrom = `containers c
 JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 JOIN image_findings f ON f.digest=c.image_digest`

// actNowImageWhere is the act-now condition of one image finding f of container c (actNowImageFrom).
// ?1 is nowStr().
func actNowImageWhere(act string) string {
	return `c.scan_ref<>'' AND f.hasfix=1
 AND (f.sevrank=0 OR f.tier_rank=0 OR f.vuln_id IN (` + act + `))
 AND NOT (f.vex_status IN ('not_affected','fixed') AND f.vuln_id NOT IN (` + act + `))
 AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=c.host AND a.image<>'' AND a.vuln_id=f.vuln_id AND a.state='not_affected' AND a.expires_at>?1
  AND a.image=(CASE WHEN instr(c.scan_ref,'@')>1 AND substr(c.scan_ref,instr(c.scan_ref,'@')+1,7)='sha256:' THEN substr(c.scan_ref,1,instr(c.scan_ref,'@')-1) ELSE '' END)
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`
}

// actNowSet is the SELECT of the CVE ids that are on KEV or at the EPSS floor.
func actNowSet(floor float64) string {
	return `SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=` + strconv.FormatFloat(floor, 'g', -1, 64)
}

// ActNowFleet is the act-now state of the whole fleet (or a tenant): each CVE counts once, not
// once per host or package.
type ActNowFleet struct {
	// CVEs are the distinct CVE ids with an act-now finding on a host OS or a container image.
	CVEs int
	// Images are the distinct scanned container images with an act-now finding.
	Images int
}

// ActNowFleetScoped counts the act-now CVEs and images in sc. The count has the conditions of
// HostStatus.ActNow (actNowGroupWhere, actNowImageWhere) but is read from small parts:
//
//   - the CVEs of the container findings come from the stored list of each scanned digest
//     (digest_act_cve), not from a pass over the findings of every container;
//   - an image assessment (not_affected, in force) can only matter for the CVEs and hosts it names.
//     The CVEs without such an assessment need no per-container test. The few CVEs with one go
//     through the full test of actNowImageWhere;
//   - the images count from digest_act (the stored count of each digest), except on a host with an
//     image assessment: the containers of that host go through the full test.
//
// The result is kept until the next commit (and until an assessment expires), for each scope.
// TestHostActNowEqualsTheDirectCount (checkFleet) compares it with the direct query.
func (s *Store) ActNowFleetScoped(ctx context.Context, sc Scope) (ActNowFleet, error) {
	floor := s.thirdEPSSFloor()
	var live int // the assessments in force: this count changes when one expires
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM assessments WHERE state='not_affected' AND expires_at>?1`, s.nowStr()).Scan(&live); err != nil {
		return ActNowFleet{}, err
	}
	key := "actnowfleet\x00" + strconv.FormatFloat(floor, 'g', -1, 64) + "\x00" + strconv.Itoa(live) + "\x00" + sc.json() + "\x00" + sc.host
	return memoAtVersion(ctx, s, key, func() (ActNowFleet, error) { return s.actNowFleetRead(ctx, sc, floor) })
}

// actNowFleetRead is the read of ActNowFleetScoped, without the kept result.
func (s *Store) actNowFleetRead(ctx context.Context, sc Scope, floor float64) (ActNowFleet, error) {
	act := actNowSet(floor)
	var out ActNowFleet
	scope := func(col string) string { return `AND ` + sc.cond(col, "?2") }
	args := func() []any { return sc.with(s.nowStr(), sc.json()) }
	const imgAssessed = `SELECT %s FROM assessments WHERE image<>'' AND state='not_affected' AND expires_at>?1`
	assessedV := fmt.Sprintf(imgAssessed, "vuln_id")
	assessedH := fmt.Sprintf(imgAssessed, "host")
	scanned := `SELECT c.image_digest FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 WHERE c.scan_ref<>'' ` + scope("c.host")
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM (
 SELECT g.vuln_id FROM finding_groups g WHERE `+actNowGroupWhere(act)+` `+scope("g.host")+`
 UNION SELECT a.vuln_id FROM digest_act_cve a WHERE a.digest IN (`+scanned+`) AND a.vuln_id NOT IN (`+assessedV+`)
 UNION SELECT f.vuln_id FROM `+actNowImageFrom+` WHERE `+actNowImageWhere(act)+` `+scope("c.host")+` AND f.vuln_id IN (`+assessedV+`))`, args()...).Scan(&out.CVEs) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return out, err
	}
	err = s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM (
 SELECT c.image_digest FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN digest_act d ON d.digest=c.image_digest
 WHERE c.scan_ref<>'' `+scope("c.host")+` AND c.host NOT IN (`+assessedH+`)
 UNION SELECT c.image_digest FROM `+actNowImageFrom+` WHERE `+actNowImageWhere(act)+` `+scope("c.host")+` AND c.host IN (`+assessedH+`))`, args()...).Scan(&out.Images) // #nosec G202 -- constant fragments, every value is bound
	return out, err
}

// hostActNow returns the act-now count per host (hosts without one are absent). The count is the
// one of actNowGroupWhere and actNowImageWhere, built from small parts instead of a pass over every
// finding of every container:
//
//   - host findings: the groups with a fix that are critical or tier "now" come from the group counts
//     (finding_group_counts); the ones that only the act set makes act-now come from the act set walked
//     through the index of its CVEs; the groups with a current not_affected assessment are taken off,
//     found from the assessments;
//   - container findings: the stored count of each scanned digest (digest_act) times the containers of
//     the host that run it, less the findings of those containers that a current not_affected
//     assessment covers, found from the assessments.
//
// TestHostActNowEqualsTheDirectCount compares this with the direct count over every row.
func (s *Store) hostActNow(ctx context.Context) (map[string]int, error) {
	floor := s.thirdEPSSFloor()
	act := actNowSet(floor)
	now := s.nowStr()
	type hn struct {
		h string
		n int
	}
	out := map[string]int{}
	add := func(sign int, q, hostTbl, hostCol string, args ...any) error {
		scan := func(r *sql.Rows, x *hn) error { return r.Scan(&x.h, &x.n) }
		var rows []hn
		var err error
		if hostTbl != "" { // a read of the groups of each host: kept by host
			i := strings.LastIndex(q, " GROUP BY ")
			partQ := q[:i] + ` AND ` + hostCol + ` IN (SELECT value FROM json_each(?40))` + q[i:]
			if strings.Contains(q, " CROSS JOIN finding_groups g INDEXED BY finding_groups_fix_vuln ON g.vuln_id=a.cve") {
				// the changed hosts drive the read: their groups, tested against the act set
				partQ = `SELECT g.host, COUNT(*) FROM finding_groups g WHERE g.host IN (SELECT value FROM json_each(?40)) AND g.hasfix=1 AND g.sevrank<>0 AND g.tier_rank<>0
 AND (EXISTS (SELECT 1 FROM kev k WHERE k.cve=g.vuln_id) OR EXISTS (SELECT 1 FROM epss e WHERE e.cve=g.vuln_id AND e.score>0 AND e.score>=` + strconv.FormatFloat(floor, 'g', -1, 64) + `)) GROUP BY g.host`
			}
			rows, err = queryAllMemoHost(ctx, s, q, hostTbl, func(x *hn) string { return x.h }, scan, func(hosts []string) (string, []any) {
				hj, _ := json.Marshal(hosts)
				return partQ, rowArgs(nil, changedHostsParam, string(hj))
			})
		} else if len(args) == 0 { // reads of stored counts only: kept until the next commit
			rows, err = queryAllMemo(ctx, s, q, scan)
		} else {
			rows, err = queryAll(ctx, s.q(), q, scan, args...)
		}
		for _, x := range rows {
			out[x.h] += sign * x.n
		}
		return err
	}
	latest := `a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`
	steps := []struct {
		sign    int
		q       string
		args    []any
		hostTbl string // the host table of a read that is kept by host
		hostCol string
	}{
		{1, `SELECT host, SUM(n) FROM finding_group_counts WHERE hasfix=1 AND (sevrank=0 OR tier_rank=0) GROUP BY host`, nil, "finding_group_counts", "host"},
		{1, `SELECT g.host, COUNT(*) FROM (` + act + `) a CROSS JOIN finding_groups g INDEXED BY finding_groups_fix_vuln ON g.vuln_id=a.cve
 WHERE g.hasfix=1 AND g.sevrank<>0 AND g.tier_rank<>0 GROUP BY g.host`, nil, "finding_groups", "g.host"},
		{-1, `SELECT g.host, COUNT(*) FROM assessments a JOIN finding_groups g ON g.host=a.host AND g.vuln_id=a.vuln_id
 WHERE a.image='' AND a.state='not_affected' AND a.expires_at>?1 AND ` + latest + `
 AND g.hasfix=1 AND (g.sevrank=0 OR g.tier_rank=0 OR g.vuln_id IN (` + act + `)) GROUP BY g.host`, []any{now}, "", ""},
		{1, `SELECT c.host, SUM(d.n) FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 JOIN digest_act d ON d.digest=c.image_digest WHERE c.scan_ref<>'' GROUP BY c.host`, nil, "", ""},
		{-1, `SELECT c.host, COUNT(*) FROM assessments a JOIN containers c ON c.host=a.host
 JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings f ON f.digest=c.image_digest AND f.vuln_id=a.vuln_id
 WHERE a.image<>'' AND a.state='not_affected' AND a.expires_at>?1 AND ` + latest + ` AND c.scan_ref<>''
 AND a.image=(CASE WHEN instr(c.scan_ref,'@')>1 AND substr(c.scan_ref,instr(c.scan_ref,'@')+1,7)='sha256:' THEN substr(c.scan_ref,1,instr(c.scan_ref,'@')-1) ELSE '' END)
 AND ` + imageActSQL(floor) + ` GROUP BY c.host`, []any{now}, "", ""},
	}
	for _, st := range steps {
		if err := add(st.sign, st.q, st.hostTbl, st.hostCol, st.args...); err != nil { // #nosec G202 -- constant fragments, every value is bound
			return nil, err
		}
	}
	for h, n := range out {
		if n <= 0 {
			delete(out, h)
		}
	}
	return out, nil
}
