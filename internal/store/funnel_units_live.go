package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// funnelUpdatesLive is the level 1 computation that reads the groups on every request (as before
// migration 0081). It is the oracle of funnel_units in the tests, and the answer while the table is
// being built after a start (Store.funnelStale). The SQL side takes the groups with a fix whose
// tier is Immediate or whose CVE is on KEV or has a high EPSS; the groups of the
// exception rows (assessed, kernel, orphaned, third-party) are read out of it and
// judged here by their real state.
func (s *Store) funnelUpdatesLive(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, out *Funnel) error {
	if f.Location == LocContainer {
		return nil // image findings need a new image, not a package update
	}
	keys := []string{}
	for i := range exc {
		if e := &exc[i]; e.loc == 0 {
			keys = append(keys, e.key.host+"\x1f"+e.key.id+"\x1f"+e.key.src+"\x1f"+e.key.ver)
		}
	}
	kj, _ := json.Marshal(keys)
	hostsJSON := ""
	if f.Hosts != nil {
		b, _ := json.Marshal(f.Hosts)
		hostsJSON = string(b)
	}
	q := funnelUpdatesSQL()
	if f.Host != "" {
		// one host: a plain equality is an index constraint, an OR with a bound parameter is not
		q = strings.ReplaceAll(q, "(?1='' OR g.host=?1)", "g.host=?1")
	}
	type row struct {
		h, e, p, v, c string
		r             int
		f, i          string
		k             int
		m             string
	}
	rs, err := queryAll(ctx, s.q(), q, func(r *sql.Rows, x *row) error {
		return r.Scan(&x.h, &x.e, &x.p, &x.v, &x.c, &x.r, &x.f, &x.i, &x.k, &x.m)
	}, f.Host, hostsJSON, f.scope.json(), string(kj), s.thirdEPSSFloor())
	if err != nil {
		return err
	}
	units := map[unitKey]*unitAcc{}
	get := func(k unitKey, kernel bool) *unitAcc {
		u := units[k]
		if u == nil {
			u = &unitAcc{kernel: kernel}
			units[k] = u
		}
		return u
	}
	for _, r := range rs {
		u := get(unitKey{r.h, r.e, r.p, r.v}, r.k == 1)
		u.add(r.c, r.r, r.i, r.f, strings.Split(r.m, ",")...)
	}
	// the exception rows by their real state
	cleanup := map[unitKey]bool{}
	for i := range exc {
		e := &exc[i]
		if e.loc != 0 || e.fin == nil || !e.hasFix || !e.kept || !(e.tier == TierRank(TierNow) || act[e.vuln]) {
			continue
		}
		fi := e.fin
		kernel := fi.Ecosystem == EcoDeb && IsKernelPackage(fi.Pkg)
		pkg, ver := e.key.src, e.key.ver
		if kernel {
			pkg, ver = "kernel", ""
		}
		k := unitKey{e.host, e.key.eco, pkg, ver}
		if fi.KernelInactive || fi.Orphaned || fi.KernelRebootPending {
			cleanup[k] = true
			continue
		}
		fam := ""
		if kernel {
			fam = kernelFamilyOf(fi.Pkg)
		}
		get(k, kernel).add(e.vuln, e.sev, fi.Installed, fi.FixedVersion, fam)
	}
	for k := range cleanup {
		if units[k] == nil {
			out.Cleanup++
		}
	}
	hosts := map[string]bool{}
	list := make([]FunnelUpdate, 0, len(units))
	for k, u := range units {
		hosts[k.host] = true
		worst := 4
		for _, r := range u.cves {
			worst = min(worst, r)
		}
		list = append(list, FunnelUpdate{Host: k.host, Ecosystem: k.eco, Package: k.pkg, Kernel: u.kernel, KernelFamily: u.family(),
			Installed: pickDeb(u.installed, -1), FixedIn: pickDeb(u.fixd, 1), CVEs: len(u.cves), Worst: severityOf(worst)})
	}
	slices.SortFunc(list, func(a, b FunnelUpdate) int {
		if c := rankOf(severityRank, a.Worst) - rankOf(severityRank, b.Worst); c != 0 {
			return c
		}
		if c := b.CVEs - a.CVEs; c != 0 {
			return c
		}
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return strings.Compare(a.Package, b.Package)
	})
	out.units = list
	out.UpdateCount, out.UpdateHosts = len(list), len(hosts)
	if len(list) > FunnelListMax {
		list, out.Truncated = list[:FunnelListMax], true
	}
	out.Updates = list
	return nil
}
