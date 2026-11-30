package store

import (
	"context"
	"encoding/json"
	"strings"
)

// Third-party repository packages: a deb package that no Debian/Ubuntu archive
// carries but that a third-party apt repository does (out_of_distro with an
// origin other than "dpkg-status", e.g. "Zabbix", "Docker"). The distro security
// tracker describes the distro's own build of the source, not this package, so
// its entries can be wrong for it (a "will_not_fix" entry without a fixed
// version matches every version). Such a group is labelled, the distro vendor
// verdicts are not applied to it and, when the switch is on (SetThirdPartyRepos),
// a no-fix finding without KEV, high EPSS or a human assessment moves to the
// plan tier. Everything is derived at read time, nothing is stored.

// ThirdPartyLabel is the fix text of a third-party group. The origin is
// untrusted text: callers escape it (html/template does).
func ThirdPartyLabel(origin string) string {
	return "third-party package (origin " + origin + "): the distro tracker entry describes the Debian/Ubuntu build, not this package; check the vendor's advisories"
}

// SetThirdPartyRepos switches the lowering of no-fix findings of third-party
// packages on (config [inventory] third_party_repos). Off (the default) only the
// label and the filter exist. The EPSS floor is the one of the maintainer VEX
// (SetVEX). Call it once at startup, before OpenReadPool.
func (s *Store) SetThirdPartyRepos(on bool) {
	s.thirdOn = on
	if s.reader != nil {
		s.reader.thirdOn = on
	}
}

func (s *Store) thirdEPSSFloor() float64 {
	if s.vexEPSS <= 0 {
		return DefaultVexEPSSFloor
	}
	return s.vexEPSS
}

// thirdSet is, per host, the packages of a third-party repository.
type thirdSet map[string]*thirdHost

type thirdHost struct {
	names map[string]bool
	nv    map[[2]string]string // (name, version) -> origin
}

func (s *Store) thirdSets(ctx context.Context) (thirdSet, error) {
	return s.thirdSetsFor(ctx, AllScope)
}

// thirdSetsFor is thirdSets narrowed to the single host of sc, when set.
func (s *Store) thirdSetsFor(ctx context.Context, sc Scope) (thirdSet, error) {
	rows, err := s.q().QueryContext(ctx, `SELECT host,name,version,origin FROM out_of_distro WHERE origin<>'dpkg-status'`+sc.hostEq("host"), sc.with()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := thirdSet{}
	for rows.Next() {
		var h, n, v, o string
		if err := rows.Scan(&h, &n, &v, &o); err != nil {
			return nil, err
		}
		th := out[h]
		if th == nil {
			th = &thirdHost{names: map[string]bool{}, nv: map[[2]string]string{}}
			out[h] = th
		}
		th.names[n] = true
		th.nv[[2]string{n, v}] = o
	}
	return out, rows.Err()
}

func (t thirdSet) candidate(host, eco, pkg, installed string) bool {
	if eco != EcoDeb {
		return false
	}
	h := t[host]
	if h == nil {
		return false
	}
	_, ok := h.nv[[2]string{pkg, installed}]
	return ok
}

// thirdParty: the group is deb, its representative row is a third-party package
// and every binary of the group is a third-party package of the host. It returns
// the origin of the representative row.
func (t thirdSet) thirdParty(host, eco, pkg, installed string, binaries []string) (string, bool) {
	if !t.candidate(host, eco, pkg, installed) {
		return "", false
	}
	h := t[host]
	if !allBinaries(binaries, func(b string) bool { return h.names[b] }) {
		return "", false
	}
	o := h.nv[[2]string{pkg, installed}]
	if o == "" {
		o = "unknown"
	}
	return o, true
}

func (t thirdSet) keys(only map[string]bool) []string {
	var out []string
	for host, h := range t {
		if only != nil && !only[host] {
			continue
		}
		for nv := range h.nv {
			out = append(out, host+"\x1f"+nv[0]+"\x1f"+nv[1])
		}
	}
	return out
}

func (t thirdSet) pkgNames(only map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for host, h := range t {
		if only != nil && !only[host] {
			continue
		}
		for n := range h.names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// thirdHighRisk returns those of the CVEs that are on CISA KEV or have an EPSS
// score of at least the floor: these are never lowered.
func (s *Store) thirdHighRisk(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	ij, _ := json.Marshal(ids)
	rows, err := s.q().QueryContext(ctx, `SELECT cve FROM kev WHERE cve IN (SELECT value FROM json_each(?1))
 UNION SELECT cve FROM epss WHERE score>=?2 AND cve IN (SELECT value FROM json_each(?1))`, string(ij), s.thirdEPSSFloor())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out[c] = true
	}
	return out, rows.Err()
}

// thirdLowered applies the lowering rule to a derived third-party group: the
// switch is on, no fixed version (with one the comparison is real), no KEV or
// high EPSS (risk) and no human assessment of any state.
func (s *Store) thirdLowered(g *Finding, risk map[string]bool) bool {
	return s.thirdOn && g.ThirdParty && g.FixedVersion == "" && g.Assessment == nil && !risk[g.VulnID]
}

// thirdRiskIDs are the CVEs of the groups that may be lowered, for thirdHighRisk.
func (s *Store) thirdRiskIDs(gs []*Finding) []string {
	if !s.thirdOn {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	for _, g := range gs {
		if g.ThirdParty && g.FixedVersion == "" && g.Assessment == nil && !seen[g.VulnID] {
			seen[g.VulnID] = true
			ids = append(ids, g.VulnID)
		}
	}
	return ids
}

// orphanThird applies orphanSplit and then thirdSplit.
func (s *Store) orphanThird(ctx context.Context, sc Scope, out map[string]CriticalSplit, assessed, moved map[critCand]bool) (map[string]CriticalSplit, error) {
	out, err := s.orphanSplit(ctx, sc, out, assessed, moved)
	if err != nil {
		return nil, err
	}
	return s.thirdSplit(ctx, sc, out, assessed, moved)
}

// thirdSplit moves the open critical third-party groups that are lowered out of
// NoFix of out (after orphanSplit; kernel groups are skipped through moved).
func (s *Store) thirdSplit(ctx context.Context, sc Scope, out map[string]CriticalSplit, assessed, moved map[critCand]bool) (map[string]CriticalSplit, error) {
	if !s.thirdOn {
		return out, nil
	}
	ts, err := s.thirdSetsFor(ctx, sc)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{}
	for h := range out {
		hosts[h] = true
	}
	keys := ts.keys(hosts)
	if len(keys) == 0 {
		return out, nil
	}
	cur, err := s.currentAssessments(ctx, sc)
	if err != nil {
		return nil, err
	}
	kj, _ := json.Marshal(keys)
	nj, _ := json.Marshal(ts.pkgNames(hosts))
	cutoff := s.parkCutoff()
	rows, err := s.q().QueryContext(ctx, `SELECT host, vuln_id, gs, gv, pkg, installed, binaries, fixed_version, first_seen FROM finding_groups
 WHERE sevrank=0 AND ecosystem='deb' AND maxfix=0 AND pkg IN (SELECT value FROM json_each(?3)) AND host||char(31)||pkg||char(31)||installed IN (SELECT value FROM json_each(?1)) AND `+sc.cond("host", "?2"), sc.with(string(kj), sc.json(), string(nj))...) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	var cs []critCand
	var ids []string
	seen := map[string]bool{}
	for rows.Next() {
		var host, vuln, gs, gv, pkg, inst, bins, fixed, first string
		if err := rows.Scan(&host, &vuln, &gs, &gv, &pkg, &inst, &bins, &fixed, &first); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if isParked(cutoff, fixed, first) {
			continue // parked: counted apart
		}
		c := critCand{host, vuln, gs, gv}
		if assessed[c] || moved[c] || cur[[2]string{host, vuln}] != nil {
			continue
		}
		if _, ok := ts.thirdParty(host, EcoDeb, pkg, inst, strings.Split(bins, "\n")); !ok {
			continue
		}
		cs = append(cs, c)
		if !seen[vuln] {
			seen[vuln] = true
			ids = append(ids, vuln)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close() // the pool has one connection
	risk, err := s.thirdHighRisk(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if risk[c.vuln] {
			continue
		}
		sp := out[c.host]
		sp.ThirdParty++
		sp.NoFix--
		out[c.host] = sp
	}
	return out, nil
}
