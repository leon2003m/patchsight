package store

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixCandidatesOld is the first implementation of FixCandidatesScoped, kept as the
// oracle of the fast one: the whole list through the block-by-block page code
// (one read per block, a limit below AllRows) and one query per side table.
func (s *Store) fixCandidatesOld(ctx context.Context, sc Scope, q FixCandidatesQuery) (FixCandidates, error) {
	out := FixCandidates{DoNow: map[[3]string]bool{}, Hosts: map[string]*FixHost{}, Containers: map[[2]string]FixContainer{},
		PkgVersions: map[[2]string]string{}, Still: map[string]StillVulnerable{}}
	f := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host}, Location: q.Location, Fix: FixAvailable, Park: true}
	l, err := s.ListCombinedPage(ctx, sc, f, 0, 5_000_000)
	if err != nil {
		return out, err
	}
	out.Findings = l.Findings
	if q.Location != LocContainer {
		ff := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host}, Park: true}
		ff.scope = sc
		ff.setPark(s)
		// the units as the live computation of the groups gives them (the oracle of funnel_units)
		_, exc, fs, err := s.listCombinedPage(ctx, sc, funnelFilter(ff), 0, 0)
		if err != nil {
			return out, err
		}
		act, err := s.actCVEs(ctx)
		if err != nil {
			return out, err
		}
		var fn Funnel
		if err := s.funnelUpdatesLive(ctx, fs, exc, act, &fn); err != nil {
			return out, err
		}
		for _, u := range fn.units {
			out.DoNow[[3]string{u.Host, u.Ecosystem, u.Package}] = true
		}
	}
	hostSet, ctrKeys, debPairs := map[string]bool{}, map[[2]string]bool{}, map[string]bool{}
	for _, l := range out.Findings {
		hostSet[l.Host] = true
		if l.Container != "" {
			ctrKeys[[2]string{l.Host, l.Container}] = true
			continue
		}
		for _, b := range l.Binaries {
			debPairs[b] = true
		}
		debPairs[l.Pkg] = true
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return out, nil
	}
	hj := jsonNames(hosts)
	if err := s.fixHosts(ctx, hj, &out); err != nil {
		return out, err
	}
	if out.Apts, err = s.HostApts(ctx, hosts); err != nil {
		return out, err
	}
	if out.ContainerTypes, err = s.HostVirtContainers(ctx, hosts); err != nil {
		return out, err
	}
	if len(ctrKeys) > 0 {
		cs, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,image_digest,compose_project,state,compose_working_dir,compose_config_files
 FROM containers WHERE host IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, c *FixContainer) error {
				return r.Scan(&c.Host, &c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ComposeWorkingDir, &c.ComposeConfigFiles)
			}, hj)
		if err != nil {
			return out, err
		}
		for _, c := range cs {
			if ctrKeys[[2]string{c.Host, c.Name}] {
				out.Containers[[2]string{c.Host, c.Name}] = c
			}
		}
	}
	if len(debPairs) > 0 {
		names := make([]string, 0, len(debPairs))
		for n := range debPairs {
			names = append(names, n)
		}
		type pv struct{ host, name, ver string }
		ps, err := queryAll(ctx, s.q(), `SELECT host,name,version FROM packages WHERE host IN (SELECT value FROM json_each(?1)) AND name IN (SELECT value FROM json_each(?2))`,
			func(r *sql.Rows, p *pv) error { return r.Scan(&p.host, &p.name, &p.ver) }, hj, jsonNames(names))
		if err != nil {
			return out, err
		}
		for _, p := range ps {
			k := [2]string{p.host, p.name}
			if old, ok := out.PkgVersions[k]; !ok || CompareDebVersions(p.ver, old) > 0 {
				out.PkgVersions[k] = p.ver
			}
		}
	}
	st, err := s.fixStillOf(ctx, sc, hosts)
	out.Still = st
	return out, err
}

func fixKey(l *ListedFinding) string {
	return strings.Join([]string{l.Host, l.Container, l.Ecosystem, l.Pkg, l.VulnID, l.Installed, l.Path}, "\x1f")
}

// sameFixCandidates compares the two answers: the findings as a set (the order of
// the list is not part of the answer), everything else as it is. The installed
// versions are compared for the (host, package) pairs of the findings.
func sameFixCandidates(t *testing.T, label string, got, want FixCandidates) {
	t.Helper()
	norm := func(fs []ListedFinding) []ListedFinding {
		out := slices.Clone(fs)
		for i := range out {
			if len(out[i].Binaries) == 0 {
				out[i].Binaries = nil
			}
		}
		slices.SortFunc(out, func(a, b ListedFinding) int { return strings.Compare(fixKey(&a), fixKey(&b)) })
		return out
	}
	g, w := norm(got.Findings), norm(want.Findings)
	if len(g) != len(w) {
		t.Fatalf("%s: %d findings, want %d", label, len(g), len(w))
	}
	for i := range g {
		if !reflect.DeepEqual(g[i], w[i]) {
			t.Fatalf("%s: finding %d differs:\n got  %+v\n want %+v", label, i, g[i], w[i])
		}
	}
	if !reflect.DeepEqual(got.DoNow, want.DoNow) || !reflect.DeepEqual(got.Hosts, want.Hosts) || !reflect.DeepEqual(got.Apts, want.Apts) ||
		!reflect.DeepEqual(got.ContainerTypes, want.ContainerTypes) || !reflect.DeepEqual(got.Containers, want.Containers) || !reflect.DeepEqual(got.Still, want.Still) {
		t.Fatalf("%s: side tables differ:\n got  %+v\n want %+v", label, got, want)
	}
	for _, l := range want.Findings {
		if l.Container != "" {
			continue
		}
		for _, b := range append(slices.Clone(l.Binaries), l.Pkg) {
			k := [2]string{l.Host, b}
			if got.PkgVersions[k] != want.PkgVersions[k] {
				t.Fatalf("%s: version of %v: %q, want %q", label, k, got.PkgVersions[k], want.PkgVersions[k])
			}
		}
	}
}

// randomAssessments adds seeded random human assessments to a world: host
// findings (any state) and image findings (any state, so some win over a VEX
// statement and some take pairs out of the list).
func randomAssessments(t *testing.T, s *Store, seed int64) {
	t.Helper()
	ctx := context.Background()
	r := rand.New(rand.NewSource(seed))
	hosts, err := s.ListHosts(ctx)
	if err != nil || len(hosts) == 0 {
		t.Fatalf("hosts: %v", err)
	}
	ok := 0
	for i := 0; i < 150; i++ {
		h := hosts[r.Intn(len(hosts))].Name
		in := AssessInput{Host: h, VulnID: fmt.Sprintf("CVE-2026-%04d", r.Intn(30)), State: AssessStates[r.Intn(len(AssessStates))], Note: "n"}
		if in.State == AssessNotAffected {
			in.Justification = "component_not_present"
		}
		if r.Intn(2) == 0 {
			in.Image = fmt.Sprintf("reg.example/team/app%d", r.Intn(4))
		}
		if _, err := s.AssessScoped(ctx, AllScope, "t@x", in); err == nil {
			ok++
		}
	}
	if ok < 10 {
		t.Fatalf("only %d random assessments were accepted", ok)
	}
}

func TestFixCandidatesEqualsOld(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	type world struct {
		name string
		s    *Store
	}
	worlds := []world{{"perf", perfWorld(t)}, {"cve", cveWorld(t)}}
	for _, seed := range []int64{1, 2, 3} {
		w := cveWorld(t)
		randomAssessments(t, w, seed)
		worlds = append(worlds, world{fmt.Sprintf("random%d", seed), w})
	}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("none"), {}}
	compared, nonEmpty := 0, 0
	for _, w := range worlds {
		w.s.SetClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
		for _, sc := range scopes {
			for _, host := range []string{"", "h00", "h02", "h04", "h01", "nope"} {
				for _, loc := range []string{"", LocHost, LocContainer} {
					q := FixCandidatesQuery{Host: host, Location: loc}
					want, err := w.s.fixCandidatesOld(ctx, sc, q)
					if err != nil {
						t.Fatal(err)
					}
					got, err := w.s.FixCandidatesScoped(ctx, sc, q)
					if err != nil {
						t.Fatal(err)
					}
					sameFixCandidates(t, fmt.Sprintf("%s scope %v host %q loc %q", w.name, sc, host, loc), got, want)
					cp, err := w.s.FixCandidatesCompact(ctx, sc, q)
					if err != nil {
						t.Fatal(err)
					}
					sameCompact(t, fmt.Sprintf("%s compact scope %v host %q loc %q", w.name, sc, host, loc), cp, want)
					sameStream(t, ctx, fmt.Sprintf("%s stream scope %v host %q loc %q", w.name, sc, host, loc), w.s, sc, q, cp)
					compared++
					if len(want.Findings) > 0 {
						nonEmpty++
					}
				}
			}
		}
	}
	t.Logf("%d answers compared, %d with findings", compared, nonEmpty)
	if nonEmpty < 40 {
		t.Fatalf("only %d answers with findings: the worlds are too thin", nonEmpty)
	}
}

// sameCompact checks that the compact form holds the same findings as the full
// list: the host findings as they are, the container findings as the set of
// (host, container, CVE, package), where a finding the digest has but the
// container skips is not in the set, and a lowered finding is only in it when
// the container overrides the lowering. Extra findings are the real rows.
func sameCompact(t *testing.T, label string, got, want FixCandidates) {
	t.Helper()
	var wantHost []ListedFinding
	wantCtr := map[string]int{}
	for _, l := range want.Findings {
		if l.Container == "" {
			wantHost = append(wantHost, l)
		} else {
			wantCtr[l.Host+"\x1f"+l.Container+"\x1f"+l.VulnID+"\x1f"+l.Pkg]++
		}
	}
	sameFixCandidates(t, label+" (host side)", FixCandidates{Findings: got.Findings, DoNow: got.DoNow, Hosts: got.Hosts, Apts: got.Apts,
		ContainerTypes: got.ContainerTypes, Containers: want.Containers, Still: got.Still, PkgVersions: got.PkgVersions},
		FixCandidates{Findings: wantHost, DoNow: want.DoNow, Hosts: want.Hosts, Apts: want.Apts, ContainerTypes: want.ContainerTypes,
			Containers: want.Containers, Still: want.Still, PkgVersions: want.PkgVersions})
	if !reflect.DeepEqual(got.Containers, want.Containers) {
		t.Fatalf("%s: containers differ", label)
	}
	gotCtr := map[string]int{}
	for _, c := range got.Ctrs {
		skip := map[int64]bool{}
		for _, id := range c.Skip {
			skip[id] = true
		}
		for _, f := range got.Images[c.Digest] {
			if !skip[f.ID] && (!f.Lowered || slices.Contains(c.Unlowered, f.ID)) {
				gotCtr[c.Host+"\x1f"+c.Name+"\x1f"+f.VulnID+"\x1f"+f.Pkg]++
			}
		}
		for _, l := range c.Extra {
			gotCtr[c.Host+"\x1f"+c.Name+"\x1f"+l.VulnID+"\x1f"+l.Pkg]++
		}
	}
	if !reflect.DeepEqual(gotCtr, wantCtr) {
		t.Fatalf("%s: container findings differ: %d in the compact form, %d in the full list", label, len(gotCtr), len(wantCtr))
	}
}

// sameStream checks that the batches of FixHostBatches and FixContainerBatches hold
// together what FixCandidatesCompact holds: the host findings, the containers, and
// the findings of the images that the containers run. It also reads the batches of
// one and of two hosts at a time, as a page of list_fix_actions does.
func sameStream(t *testing.T, ctx context.Context, label string, s *Store, sc Scope, q FixCandidatesQuery, want FixCandidates) {
	t.Helper()
	var mu sync.Mutex
	var fs []ListedFinding
	var ctrs []FixCtr
	images := map[string][]FixImgFinding{}
	doNow := map[[3]string]bool{}
	hostInfo := map[string]*FixHost{}
	if err := s.FixHostBatches(ctx, sc, q, func(c FixCandidates) error {
		mu.Lock()
		defer mu.Unlock()
		fs = append(fs, c.Findings...)
		doNow = c.DoNow
		for h, v := range c.Hosts {
			hostInfo[h] = v
		}
		return nil
	}); err != nil {
		t.Fatal(label, err)
	}
	if err := s.FixContainerBatches(ctx, sc, q, func(c FixCandidates) error {
		mu.Lock()
		defer mu.Unlock()
		ctrs = append(ctrs, c.Ctrs...)
		for d, v := range c.Images {
			images[d] = v
		}
		return nil
	}); err != nil {
		t.Fatal(label, err)
	}
	norm := func(in []ListedFinding) []ListedFinding {
		out := slices.Clone(in)
		for i := range out {
			if len(out[i].Binaries) == 0 {
				out[i].Binaries = nil
			}
		}
		slices.SortFunc(out, func(a, b ListedFinding) int { return strings.Compare(fixKey(&a), fixKey(&b)) })
		return out
	}
	if !reflect.DeepEqual(norm(fs), norm(want.Findings)) {
		t.Fatalf("%s: host findings differ: %d in the batches, %d in the compact form", label, len(fs), len(want.Findings))
	}
	if q.Location != LocContainer && !reflect.DeepEqual(doNow, want.DoNow) {
		t.Fatalf("%s: do-now units differ", label)
	}
	byName := func(a, b FixCtr) int { return strings.Compare(a.Host+"\x1f"+a.Name, b.Host+"\x1f"+b.Name) }
	slices.SortFunc(ctrs, byName)
	wc := slices.Clone(want.Ctrs)
	slices.SortFunc(wc, byName)
	for i := range wc {
		for _, c := range []*FixCtr{&wc[i]} {
			if len(c.Skip) == 0 {
				c.Skip = nil
			}
			if len(c.Unlowered) == 0 {
				c.Unlowered = nil
			}
		}
	}
	for i := range ctrs {
		if len(ctrs[i].Skip) == 0 {
			ctrs[i].Skip = nil
		}
		if len(ctrs[i].Unlowered) == 0 {
			ctrs[i].Unlowered = nil
		}
	}
	if !reflect.DeepEqual(ctrs, wc) {
		t.Fatalf("%s: containers differ: %d in the batches, %d in the compact form", label, len(ctrs), len(wc))
	}
	for _, c := range ctrs {
		a, b := images[c.Digest], want.Images[c.Digest]
		if len(a) == 0 {
			a = nil
		}
		if len(b) == 0 {
			b = nil
		}
		slices.SortFunc(a, func(x, y FixImgFinding) int { return int(x.ID - y.ID) })
		slices.SortFunc(b, func(x, y FixImgFinding) int { return int(x.ID - y.ID) })
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: findings of image %s differ", label, c.Digest)
		}
	}
	// the hosts of the batches have the data of the compact form
	for h, v := range hostInfo {
		if w := want.Hosts[h]; !reflect.DeepEqual(v, w) {
			t.Fatalf("%s: host data of %s differs", label, h)
		}
	}
	// the same findings, asked for in groups of hosts
	if q.Host == "" && q.Hosts == nil && len(want.Hosts) > 2 {
		hs := make([]string, 0, len(want.Hosts))
		for h := range want.Hosts {
			hs = append(hs, h)
		}
		slices.Sort(hs)
		var n int
		for i := 0; i < len(hs); i += 2 {
			q2 := q
			q2.Hosts = hs[i:min(i+2, len(hs))]
			if err := s.FixHostBatches(ctx, sc, q2, func(c FixCandidates) error {
				mu.Lock()
				n += len(c.Findings)
				mu.Unlock()
				return nil
			}); err != nil {
				t.Fatal(label, err)
			}
		}
		if q.Location != LocContainer && n != len(want.Findings) {
			t.Fatalf("%s: %d host findings read two hosts at a time, want %d", label, n, len(want.Findings))
		}
	}
}
