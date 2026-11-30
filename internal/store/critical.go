package store

import (
	"context"
	"encoding/json"
	"strings"
)

// CriticalSplit divides the open critical groups of one host (the same groups
// as VulnCritical) into six disjoint parts that add up to it, by precedence:
// KernelCleanup (installed but not booted kernel build, or any kernel package
// on a container, whatever the fix state), RebootNeeded (kernel build on a host
// with a pending reboot whose fix is already installed as a newer build),
// Orphaned (every binary is known only to dpkg's status file: no archive carries
// the version, removing it is the fix, see orphanSet), ThirdParty (a lowered no-fix group
// of a third-party repository package, see thirdparty.go), NoFix (no fix) and
// Actionable (a fix exists and still has to be installed). Parked critical
// groups (park.go) are in none of the six: they are counted apart (VulnParkedCritical
// of the host), so the six plus the parked ones add up to the critical groups.
type CriticalSplit struct{ Actionable, NoFix, KernelCleanup, RebootNeeded, Orphaned, ThirdParty int }

// hostCriticalSplit computes the CriticalSplit of the hosts in sc from the
// precomputed group counts (gc) and, at read time, the kernel groups: whether a
// build is inactive depends on the running kernel, reboot flag and virt of the
// host, which change without the findings changing, so it is never stored. Only
// the groups of the (few) inactive kernel builds are looked at.
func (s *Store) hostCriticalSplit(ctx context.Context, sc Scope, gc map[string]*groupCounts) (map[string]CriticalSplit, error) {
	out := make(map[string]CriticalSplit, len(gc))
	type cand = critCand
	assessed := map[cand]bool{}
	moved := map[cand]bool{}
	rows, err := s.q().QueryContext(ctx, `SELECT host, vuln_id, gs, gv FROM (`+assessedGroupedSQL+`) WHERE sevrank=0 AND ecosystem='deb' AND `+sc.cond("host", "?2"), sc.with(s.nowStr(), sc.json())...) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.host, &c.vuln, &c.gs, &c.gv); err != nil {
			_ = rows.Close()
			return nil, err
		}
		assessed[c] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close() // the pool has one connection: release it before more queries

	for host, c := range gc {
		out[host] = CriticalSplit{Actionable: c[0].n - c[0].nofix, NoFix: c[0].nofix - c[0].parked}
	}
	// the kernel candidates of all hosts (two queries), then their critical groups in one
	ks, err := s.kernelSetsFor(ctx, sc)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var names []string
	for host, k := range ks {
		if _, ok := out[host]; !ok {
			continue
		}
		for key := range k.m {
			if !seen[key[0]] {
				seen[key[0]] = true
				names = append(names, key[0])
			}
		}
	}
	if len(names) == 0 {
		return s.orphanThird(ctx, sc, out, assessed, moved)
	}
	nj, _ := json.Marshal(names)
	cutoff := s.parkCutoff()
	grows, err := s.q().QueryContext(ctx, `SELECT host, vuln_id, gs, gv, binaries, maxfix, fixed_version, first_seen FROM finding_groups
 WHERE sevrank=0 AND ecosystem='deb' AND gs IN (SELECT value FROM json_each(?1)) AND `+sc.cond("host", "?2"), sc.with(string(nj), sc.json())...) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	defer grows.Close()
	for grows.Next() {
		var host, vuln, gs, gv, bins, fixed, first string
		var maxfix int
		if err := grows.Scan(&host, &vuln, &gs, &gv, &bins, &maxfix, &fixed, &first); err != nil {
			return nil, err
		}
		if maxfix == 0 && isParked(cutoff, fixed, first) {
			continue // parked: counted apart, not in a category
		}
		k, sp := ks[host], out[host]
		if k == nil || !k.m[[2]string{gs, gv}] {
			continue
		}
		// as hostGroups: one user-space binary keeps the group's normal tier
		if assessed[cand{host, vuln, gs, gv}] || !allBinaries(strings.Split(bins, "\n"), IsContainerNoEffectPackage) {
			continue
		}
		switch {
		case k.inactive[[2]string{gs, gv}]:
			sp.KernelCleanup++
		case maxfix != 0 && RebootPending(fixed, k.pending[[2]string{gs, gv}]):
			sp.RebootNeeded++
		default:
			continue
		}
		if maxfix == 0 {
			sp.NoFix--
		} else {
			sp.Actionable--
		}
		out[host] = sp
		moved[cand{host, vuln, gs, gv}] = true
	}
	if err := grows.Err(); err != nil {
		return nil, err
	}
	_ = grows.Close() // the pool has one connection
	return s.orphanThird(ctx, sc, out, assessed, moved)
}
