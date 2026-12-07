package store

import (
	"context"
	"encoding/json"
	"strings"
)

// OrphanedFixText is the fix text of a deb group whose binaries are all
// orphaned (see orphanSet).
const OrphanedFixText = "no archive carries this version (left over from an older release or installed by hand): remove or replace it"

// orphanSet is, per host, the packages that only dpkg's status file knows
// (out_of_distro origin "dpkg-status": no configured archive carries the
// installed version). Third-party repositories have another origin and are not
// in it. Derived at read time from the inventory, never stored with findings.
type orphanSet map[string]*orphanHost

// pkgHost is the package set of one host: the names, and the (name, version) pairs with a value V.
type pkgHost[V any] struct {
	names map[string]bool
	nv    map[[2]string]V
}

// hostSetKeys lists the "host\x1fname\x1fversion" keys of the hosts in only (nil = all).
func hostSetKeys[V any](set map[string]*pkgHost[V], only map[string]bool) []string {
	var out []string
	for host, h := range set {
		if only != nil && !only[host] {
			continue
		}
		for nv := range h.nv {
			out = append(out, host+"\x1f"+nv[0]+"\x1f"+nv[1])
		}
	}
	return out
}

// hostSetPkgNames lists the distinct package names of the hosts in only (nil = all).
func hostSetPkgNames[V any](set map[string]*pkgHost[V], only map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for host, h := range set {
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

type orphanHost = pkgHost[bool] // nv: (name, version) -> true

// orphanSets loads the dpkg-status rows of every host (a small table).
func (s *Store) orphanSets(ctx context.Context) (orphanSet, error) {
	return s.orphanSetsFor(ctx, AllScope)
}

// orphanSetsFor is orphanSets narrowed to the single host of sc, when set.
func (s *Store) orphanSetsFor(ctx context.Context, sc Scope) (orphanSet, error) {
	rows, err := s.q().QueryContext(ctx, `SELECT host,name,version FROM out_of_distro WHERE origin='dpkg-status'`+sc.hostEq("host"), sc.with()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := orphanSet{}
	for rows.Next() {
		var h, n, v string
		if err := rows.Scan(&h, &n, &v); err != nil {
			return nil, err
		}
		oh := out[h]
		if oh == nil {
			oh = &orphanHost{names: map[string]bool{}, nv: map[[2]string]bool{}}
			out[h] = oh
		}
		oh.names[n] = true
		oh.nv[[2]string{n, v}] = true
	}
	return out, rows.Err()
}

// candidate reports whether the representative row (pkg, installed) of a deb
// group is such a package: the SQL side selects exactly these groups, orphaned
// then decides on all binaries.
func (o orphanSet) candidate(host, eco, pkg, installed string) bool {
	if eco != EcoDeb {
		return false
	}
	h := o[host]
	return h != nil && h.nv[[2]string{pkg, installed}]
}

// orphaned: the group is deb, its representative row matches the installed
// version known only to dpkg and every binary of the group is such a package
// of the host. (The other binaries are matched by name: a group holds the
// binaries of one source build, which share one version.)
func (o orphanSet) orphaned(host, eco, pkg, installed string, binaries []string) bool {
	if !o.candidate(host, eco, pkg, installed) {
		return false
	}
	h := o[host]
	return allBinaries(binaries, func(b string) bool { return h.names[b] })
}

// keys are the "host\x1fname\x1fversion" candidate keys, for the hosts in only
// (nil = all).
func (o orphanSet) keys(only map[string]bool) []string { return hostSetKeys(o, only) }

// pkgNames are the distinct package names (for an index lookup by package).
func (o orphanSet) pkgNames(only map[string]bool) []string { return hostSetPkgNames(o, only) }

// critCand identifies a critical group: host, CVE, source name and version.
type critCand struct{ host, vuln, gs, gv string }

// orphanSplit moves the open critical orphaned groups out of Actionable and
// NoFix of out (kernel cleanup and reboot pending go first: moved holds those).
func (s *Store) orphanSplit(ctx context.Context, sc Scope, out map[string]CriticalSplit, assessed, moved map[critCand]bool) (map[string]CriticalSplit, error) {
	os, err := s.orphanSetsFor(ctx, sc)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{}
	for h := range out {
		hosts[h] = true
	}
	keys := os.keys(hosts)
	if len(keys) == 0 {
		return out, nil
	}
	kj, _ := json.Marshal(keys)
	nj, _ := json.Marshal(os.pkgNames(hosts))
	cutoff := s.parkCutoff()
	rows, err := s.q().QueryContext(ctx, `SELECT host, vuln_id, gs, gv, pkg, installed, binaries, maxfix, fixed_version, first_seen FROM finding_groups
 WHERE sevrank=0 AND ecosystem='deb' AND pkg IN (SELECT value FROM json_each(?3)) AND host||char(31)||pkg||char(31)||installed IN (SELECT value FROM json_each(?1)) AND `+sc.cond("host", "?2"), sc.with(string(kj), sc.json(), string(nj))...) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var host, vuln, gs, gv, pkg, inst, bins, fixed, first string
		var maxfix int
		if err := rows.Scan(&host, &vuln, &gs, &gv, &pkg, &inst, &bins, &maxfix, &fixed, &first); err != nil {
			return nil, err
		}
		if maxfix == 0 && isParked(cutoff, fixed, first) {
			continue // parked: counted apart, not in a category
		}
		c := critCand{host, vuln, gs, gv}
		if assessed[c] || moved[c] {
			continue
		}
		if !os.orphaned(host, EcoDeb, pkg, inst, strings.Split(bins, "\n")) {
			continue
		}
		sp := out[host]
		sp.Orphaned++
		if maxfix == 0 {
			sp.NoFix--
		} else {
			sp.Actionable--
		}
		out[host] = sp
	}
	return out, rows.Err()
}
