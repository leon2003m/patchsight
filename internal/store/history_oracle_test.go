package store

// Time-travel oracle (docs/HISTORY-DESIGN.md H6): a random sequence of import
// steps (snapshots with package, container, tenant and host-presence changes,
// host scans, image scans, failures, limited scans, the gone sweeper) runs
// against the real store under a fake clock while the test keeps the true state
// in plain Go. At the end the date-D answers of HistoryAsOf, host side and
// container side, in known and exposed mode, for random (D, CVE, host) and for
// the fleet under several scopes, must equal the oracle.
//
// The world is small on purpose: packages p0..p3 with versions 0 (not
// installed) to 5, two CVEs per package (vulnerable below version 2, below 4),
// so a package upgrade fixes one or both. A scan shows exactly what the true
// package versions are vulnerable to.

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const (
	orHosts   = 6
	orPkgs    = 4
	orCVEs    = 8
	orDigests = 5
	orCtrs    = 3
	orMaxVer  = 5
)

func orCVEID(j int) string { return fmt.Sprintf("CVE-2026-%04d", j+1) }
func orPkgOf(j int) int    { return j % orPkgs }
func orFixOf(j int) int    { return 2 + 2*(j/orPkgs) }
func orPkgName(p int) string {
	return "p" + strconv.Itoa(p)
}

type orIv struct{ from, to int64 } // to 0 = open

func (v orIv) covers(d int64) bool { return v.from <= d && (v.to == 0 || d < v.to) }

func orAnyIv(ivs []orIv, d int64) bool {
	for _, v := range ivs {
		if v.covers(d) {
			return true
		}
	}
	return false
}

func orOpenIv(ivs *[]orIv) bool { n := len(*ivs); return n > 0 && (*ivs)[n-1].to == 0 }

type orChange struct {
	pkg, old, new int
	from, to      int64
}

type orEp struct {
	cve              int
	opened, closed   int64
	present, fixedTo int64
	initial          bool
}

type orDeploy struct {
	ctr, digest int
	from, to    int64
}

type orHost struct {
	name, tenant         string
	inst                 [orPkgs]int
	known                [orPkgs]int
	hasList, swept       bool
	present              bool
	goneAt, returnAt     int64
	gapLeft              int
	lastList             int64
	changes              []orChange
	eps                  []*orEp
	open                 map[int]*orEp
	prevGood, firstScan  int64
	goneIv, scanGap, inv []orIv
	ctr                  [orCtrs]int // digest index+1, 0 = none
	deploys              []*orDeploy
	openDep              [orCtrs]*orDeploy
}

type orDigest struct {
	firstScan int64
	set       map[int]bool
	eps       []*orEp
	open      map[int]*orEp
	gaps      []orIv
}

type orWorld struct {
	t     *testing.T
	s     *Store
	rng   *rand.Rand
	clock time.Time
	start int64
	hosts []*orHost
	digs  []*orDigest
	ctx   context.Context
	steps int
}

func (w *orWorld) now() int64 { return w.clock.Unix() }

func orFindings(h *orHost, cves []int) []Finding {
	var fs []Finding
	for _, j := range cves {
		p := orPkgOf(j)
		v := strconv.Itoa(h.inst[p])
		fs = append(fs, Finding{Host: h.name, Pkg: orPkgName(p), Installed: v, VulnID: orCVEID(j), Severity: "HIGH", SourceName: orPkgName(p),
			SourceVersion: v, AttackVector: "network", PrivRequired: "none", Impact: "code-exec", FixedVersion: strconv.Itoa(orFixOf(j))})
	}
	return fs
}

func orVulnerable(h *orHost) []int {
	var out []int
	for j := 0; j < orCVEs; j++ {
		if v := h.inst[orPkgOf(j)]; v > 0 && v < orFixOf(j) {
			out = append(out, j)
		}
	}
	return out
}

func (w *orWorld) snapshot() {
	t := w.now()
	var snaps []HostSnapshot
	var present int
	for _, h := range w.hosts {
		if h.present {
			present++
		}
	}
	for i, h := range w.hosts {
		// the true machine changes whether or not the inventory sees it
		if w.rng.Intn(4) == 0 {
			for n := 1 + w.rng.Intn(2); n > 0; n-- {
				h.inst[w.rng.Intn(orPkgs)] = w.rng.Intn(orMaxVer + 1)
			}
		}
		if w.rng.Intn(6) == 0 {
			c := w.rng.Intn(orCtrs)
			h.ctr[c] = w.rng.Intn(orDigests + 1)
		}
		switch {
		case h.present && w.steps > 5 && present > 3 && w.rng.Intn(30) == 0:
			h.present, h.goneAt = false, t
			if w.rng.Intn(3) == 0 {
				h.returnAt = 0
			} else {
				h.returnAt = t + int64(1+w.rng.Intn(4))*86400 + int64(w.rng.Intn(80000))
			}
			h.goneIv = append(h.goneIv, orIv{from: t})
			if !orOpenIv(&h.inv) {
				h.inv = append(h.inv, orIv{from: t})
			}
			present--
		case !h.present && h.returnAt > 0 && t >= h.returnAt:
			h.present, h.goneAt = true, 0
			h.goneIv[len(h.goneIv)-1].to = t
			present++
		}
		if i > 0 && h.present && w.rng.Intn(40) == 0 { // a tenant move: history follows the host
			if h.tenant == "t1" {
				h.tenant = "t2"
			} else {
				h.tenant = "t1"
			}
		}
		if !h.present {
			continue
		}
		if h.gapLeft == 0 && w.steps > 3 && w.rng.Intn(14) == 0 {
			h.gapLeft = 1 + w.rng.Intn(3)
		}
		hs := HostSnapshot{Name: h.name, ZabbixID: "z" + h.name, TenantID: h.tenant, PackagesAt: w.clock, ContainersKnown: true}
		var pk []inventory.Package
		for p := 0; p < orPkgs; p++ {
			if h.inst[p] > 0 {
				pk = append(pk, inventory.Package{Name: orPkgName(p), Version: strconv.Itoa(h.inst[p]), Arch: "amd64", SourceName: orPkgName(p)})
			}
		}
		good := h.gapLeft == 0
		if good {
			hs.Packages = pk
		} else {
			hs.Truncated = []string{"patchsight.dpkg"}
			hs.Packages = pk[:len(pk)/2] // the cut list
			h.gapLeft--
			if !orOpenIv(&h.inv) {
				h.inv = append(h.inv, orIv{from: t})
			}
		}
		for c := 0; c < orCtrs; c++ {
			if d := h.ctr[c]; d > 0 {
				dig := imgDig(d - 1)
				hs.Containers = append(hs.Containers, inventory.Container{Name: "c" + strconv.Itoa(c), ImageRef: "r/c" + strconv.Itoa(c) + ":1",
					ImageDigest: dig, ScanRef: "r/x@" + dig, State: "running"})
			}
		}
		snaps = append(snaps, hs)
		// oracle: containers (the docker list is always known)
		for c := 0; c < orCtrs; c++ {
			o := h.openDep[c]
			switch {
			case o != nil && o.digest == h.ctr[c]-1:
			case o != nil:
				o.to = t
				h.openDep[c] = nil
				fallthrough
			default:
				if h.ctr[c] > 0 {
					d := &orDeploy{ctr: c, digest: h.ctr[c] - 1, from: t}
					h.deploys = append(h.deploys, d)
					h.openDep[c] = d
				}
			}
		}
		// oracle: packages
		if !good {
			continue
		}
		if !h.hasList || h.swept {
			h.hasList, h.swept = true, false
		} else {
			for p := 0; p < orPkgs; p++ {
				if h.known[p] != h.inst[p] {
					h.changes = append(h.changes, orChange{pkg: p, old: h.known[p], new: h.inst[p], from: h.lastList, to: t})
				}
			}
		}
		h.known, h.lastList = h.inst, t
		if orOpenIv(&h.inv) {
			h.inv[len(h.inv)-1].to = t
		}
	}
	if err := w.s.ReplaceSnapshot(w.ctx, snaps); err != nil {
		w.t.Fatal(err)
	}
}

// presentSince is the window start of the latest recorded change that installed the version.
func (h *orHost) presentSince(p, ver int) int64 {
	var since int64
	for _, c := range h.changes {
		if c.pkg == p && c.new == ver && c.new != 0 {
			since = c.from
		}
	}
	return since
}

// closeInfo is fixed_to of a life that disappears in a scan at t (previous good scan prev).
func (h *orHost) closeInfo(p int, prev, t int64) int64 {
	var fixed, removed *orChange
	for i := range h.changes {
		c := &h.changes[i]
		if c.pkg != p || c.to <= prev || c.to > t {
			continue
		}
		switch {
		case c.old != 0 && c.new != 0:
			fixed = c
		case c.new == 0:
			removed = c
		}
	}
	switch {
	case fixed != nil:
		return fixed.to
	case removed != nil:
		return removed.to
	}
	return 0
}

func (w *orWorld) hostScan() {
	var cands []*orHost
	for _, h := range w.hosts {
		if h.present {
			cands = append(cands, h)
		}
	}
	h := cands[w.rng.Intn(len(cands))]
	t := w.now()
	r := w.rng.Intn(20)
	switch {
	case r < 3: // failure
		if err := w.s.SaveScanFailure(w.ctx, h.name, "boom"); err != nil {
			w.t.Fatal(err)
		}
		if !orOpenIv(&h.scanGap) {
			h.scanGap = append(h.scanGap, orIv{from: t})
		}
	case r < 5 && h.firstScan > 0: // limited: opens, never closes
		cur := orVulnerable(h)
		var sub []int
		for _, j := range cur {
			if w.rng.Intn(2) == 0 {
				sub = append(sub, j)
			}
		}
		if err := w.s.SaveScanLimits(w.ctx, h.name, "h", "v", orFindings(h, sub), true, []string{LimitFindingsCapped}); err != nil {
			w.t.Fatal(err)
		}
		for _, j := range sub {
			if h.open[j] == nil {
				ep := &orEp{cve: j, opened: t, present: h.presentSince(orPkgOf(j), h.inst[orPkgOf(j)])}
				h.open[j] = ep
				h.eps = append(h.eps, ep)
			}
		}
		if orOpenIv(&h.scanGap) {
			h.scanGap[len(h.scanGap)-1].to = t
		}
	default:
		cur := orVulnerable(h)
		if err := w.s.SaveScanLimits(w.ctx, h.name, "h", "v", orFindings(h, cur), true, nil); err != nil {
			w.t.Fatal(err)
		}
		in := map[int]bool{}
		for _, j := range cur {
			in[j] = true
			if h.open[j] == nil {
				ep := &orEp{cve: j, opened: t, present: h.presentSince(orPkgOf(j), h.inst[orPkgOf(j)])}
				h.open[j] = ep
				h.eps = append(h.eps, ep)
			}
		}
		for j, ep := range h.open {
			if !in[j] {
				ep.closed = t
				ep.fixedTo = h.closeInfo(orPkgOf(j), h.prevGood, t)
				delete(h.open, j)
			}
		}
		h.prevGood = t
		if h.firstScan == 0 {
			h.firstScan = t
		}
		if orOpenIv(&h.scanGap) {
			h.scanGap[len(h.scanGap)-1].to = t
		}
	}
}

func (w *orWorld) imageScan() {
	k := w.rng.Intn(orDigests)
	d := w.digs[k]
	t := w.now()
	dig := imgDig(k)
	toFindings := func(set map[int]bool) []Finding {
		var fs []Finding
		for j := 0; j < orCVEs; j++ {
			if set[j] {
				fs = append(fs, ifnd(orCVEID(j), "lib", "1", "HIGH", ""))
			}
		}
		return fs
	}
	mutate := func(set map[int]bool) map[int]bool {
		n := map[int]bool{}
		for j := range set {
			n[j] = true
		}
		for c := w.rng.Intn(3); c > 0; c-- {
			j := w.rng.Intn(orCVEs)
			if n[j] {
				delete(n, j)
			} else {
				n[j] = true
			}
		}
		return n
	}
	r := w.rng.Intn(20)
	switch {
	case r < 3:
		if err := w.s.SaveImageScanFailure(w.ctx, dig, "r/x@"+dig, "boom"); err != nil {
			w.t.Fatal(err)
		}
		if !orOpenIv(&d.gaps) {
			d.gaps = append(d.gaps, orIv{from: t})
		}
	case r < 6 && d.firstScan > 0:
		set := mutate(d.set)
		if err := w.s.SaveImageScanLimits(w.ctx, dig, "r/x@"+dig, "db", 0, toFindings(set), []string{LimitFindingsCapped}); err != nil {
			w.t.Fatal(err)
		}
		for j := range set {
			if d.open[j] == nil {
				ep := &orEp{cve: j, opened: t}
				d.open[j] = ep
				d.eps = append(d.eps, ep)
			}
		}
		if !orOpenIv(&d.gaps) {
			d.gaps = append(d.gaps, orIv{from: t})
		}
		// the stored current findings are the scan's; the lives are a superset
		d.set = set
	default:
		var set map[int]bool
		if d.firstScan == 0 {
			set = map[int]bool{}
			for j := 0; j < orCVEs; j++ {
				if w.rng.Intn(3) == 0 {
					set[j] = true
				}
			}
		} else {
			set = mutate(d.set)
		}
		if err := w.s.SaveImageScanLimits(w.ctx, dig, "r/x@"+dig, "db", 0, toFindings(set), nil); err != nil {
			w.t.Fatal(err)
		}
		first := d.firstScan == 0
		if first {
			d.firstScan = t
		}
		for j := range set {
			if d.open[j] == nil {
				ep := &orEp{cve: j, opened: t, initial: first}
				d.open[j] = ep
				d.eps = append(d.eps, ep)
			}
		}
		for j, ep := range d.open {
			if !set[j] {
				ep.closed = t
				delete(d.open, j)
			}
		}
		d.set = set
		if orOpenIv(&d.gaps) {
			d.gaps[len(d.gaps)-1].to = t
		}
	}
}

func (w *orWorld) sweep() {
	if _, err := w.s.HistorySweepGone(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	cut := w.now() - int64(defaultHistGoneGrace/time.Second)
	for _, h := range w.hosts {
		if !h.present && h.goneAt <= cut {
			for j, ep := range h.open {
				ep.closed, ep.fixedTo = h.goneAt, 0
				delete(h.open, j)
			}
			for c, d := range h.openDep {
				if d != nil {
					d.to = max(h.goneAt, d.from)
					h.openDep[c] = nil
				}
			}
			h.swept = true // the copy of the last good package list is gone with it
		}
	}
}

// ---- oracle answers ----

type orAnswer struct {
	state HistState
	gap   string
}

func orCovers(ep *orEp, d int64, mode HistMode, image bool) bool {
	if mode == HistKnown {
		return ep.opened <= d && (ep.closed == 0 || ep.closed > d)
	}
	if image {
		return (ep.initial || ep.opened <= d) && (ep.closed == 0 || ep.closed > d)
	}
	end := ep.fixedTo
	if end == 0 {
		end = ep.closed
	}
	return ep.present <= d && (end == 0 || end > d)
}

func (w *orWorld) goneForGood(h *orHost, d int64) bool {
	return !h.present && h.goneAt != 0 && d >= h.goneAt
}

func (w *orWorld) hostAnswer(h *orHost, cve int, d int64, mode HistMode) orAnswer {
	if d < w.start {
		return orAnswer{state: HistNoHistory}
	}
	cover := false
	if !w.goneForGood(h, d) {
		for _, ep := range h.eps {
			if ep.cve == cve && orCovers(ep, d, mode, false) {
				cover = true
			}
		}
	}
	gap := ""
	switch {
	case orAnyIv(h.goneIv, d):
		gap = HistGapGone
	case orAnyIv(h.scanGap, d):
		gap = HistGapScan
	case orAnyIv(h.inv, d):
		gap = HistGapInventory
	case h.firstScan == 0 || h.firstScan > d:
		gap = HistGapUnscanned
	}
	switch {
	case cover:
		if gap == HistGapUnscanned {
			gap = ""
		}
		return orAnswer{HistOpen, gap}
	case gap != "":
		return orAnswer{HistUnknown, gap}
	}
	return orAnswer{state: HistClean}
}

// ctrAnswers: the containers of h on d with their answers (by container name).
func (w *orWorld) ctrAnswers(h *orHost, cve int, d int64, mode HistMode) map[string]orAnswer {
	out := map[string]orAnswer{}
	if d < w.start || w.goneForGood(h, d) {
		return out
	}
	for _, dep := range h.deploys {
		if dep.from > d || (dep.to != 0 && dep.to <= d) {
			continue
		}
		dg := w.digs[dep.digest]
		cover := false
		for _, ep := range dg.eps {
			if ep.cve == cve && orCovers(ep, d, mode, true) {
				cover = true
			}
		}
		gap := ""
		switch {
		case orAnyIv(h.goneIv, d):
			gap = HistGapGone
		case orAnyIv(dg.gaps, d):
			gap = HistGapDigest
		}
		a := orAnswer{state: HistClean}
		switch {
		case cover:
			a = orAnswer{HistOpen, gap}
		case gap != "":
			a = orAnswer{HistUnknown, gap}
		case dg.firstScan == 0 || dg.firstScan > d:
			a = orAnswer{HistUnknown, HistGapUnscanned}
		}
		out["c"+strconv.Itoa(dep.ctr)] = a
	}
	return out
}

func (w *orWorld) randDate() int64 {
	end := w.now()
	switch w.rng.Intn(6) {
	case 0: // exactly at an event, or next to it
		return end - int64(w.rng.Intn(int(end-w.start)+1))
	case 1:
		return w.start - 86400 + int64(w.rng.Intn(3*86400))
	}
	return w.start - 3600 + int64(w.rng.Int63n(end-w.start+7200))
}

func (w *orWorld) compareHost(h *orHost, cve int, d int64, mode HistMode, sc Scope) {
	w.t.Helper()
	got, err := w.s.HistoryAsOf(w.ctx, sc, HistAsOfQuery{Vuln: orCVEID(cve), At: time.Unix(d, 0), Mode: mode, Host: h.name})
	if err != nil {
		w.t.Fatal(err)
	}
	if len(got.Hosts) != 1 {
		w.t.Fatalf("host %s: %d host answers", h.name, len(got.Hosts))
	}
	want := w.hostAnswer(h, cve, d, mode)
	if g := got.Hosts[0]; (orAnswer{g.State, g.Gap}) != want {
		w.t.Fatalf("host %s %s mode=%s D=%d (+%dh): got %s/%q want %s/%q\nlives %+v", h.name, orCVEID(cve), mode, d, (d-w.start)/3600,
			g.State, g.Gap, want.state, want.gap, g.Lives)
	}
	if g := got.Hosts[0]; g.State == HistOpen && len(g.Lives) == 0 {
		w.t.Fatalf("open without lives")
	}
	wc := w.ctrAnswers(h, cve, d, mode)
	gc := map[string]orAnswer{}
	for _, c := range got.Containers {
		gc[c.Container] = orAnswer{c.State, c.Gap}
	}
	if fmt.Sprint(wc) != fmt.Sprint(gc) {
		w.t.Fatalf("containers of %s %s mode=%s D=%d (+%dh): got %v want %v", h.name, orCVEID(cve), mode, d, (d-w.start)/3600, gc, wc)
	}
}

func (w *orWorld) compareFleet(cve int, d int64, mode HistMode, sc Scope, tenants map[string]bool) {
	w.t.Helper()
	got, err := w.s.HistoryAsOf(w.ctx, sc, HistAsOfQuery{Vuln: orCVEID(cve), At: time.Unix(d, 0), Mode: mode})
	if err != nil {
		w.t.Fatal(err)
	}
	wantH, wantC := map[string]orAnswer{}, map[string]orAnswer{}
	for _, h := range w.hosts {
		if !sc.All && !tenants[h.tenant] {
			continue
		}
		if a := w.hostAnswer(h, cve, d, mode); a.state == HistOpen || a.state == HistUnknown {
			if d >= w.start { // a host that did not exist yet is not listed
				wantH[h.name] = a
			}
		}
		for c, a := range w.ctrAnswers(h, cve, d, mode) {
			if a.state == HistOpen || a.state == HistUnknown {
				wantC[h.name+"/"+c] = a
			}
		}
	}
	gotH, gotC := map[string]orAnswer{}, map[string]orAnswer{}
	for _, h := range got.Hosts {
		gotH[h.Host] = orAnswer{h.State, h.Gap}
	}
	for _, c := range got.Containers {
		gotC[c.Host+"/"+c.Container] = orAnswer{c.State, c.Gap}
	}
	if fmt.Sprint(sortedAns(gotH)) != fmt.Sprint(sortedAns(wantH)) {
		w.t.Fatalf("fleet hosts %s mode=%s D=%d (+%dh) scope=%v: got %v want %v", orCVEID(cve), mode, d, (d-w.start)/3600, sc, sortedAns(gotH), sortedAns(wantH))
	}
	if fmt.Sprint(sortedAns(gotC)) != fmt.Sprint(sortedAns(wantC)) {
		w.t.Fatalf("fleet containers %s mode=%s D=%d (+%dh) scope=%v: got %v want %v", orCVEID(cve), mode, d, (d-w.start)/3600, sc, sortedAns(gotC), sortedAns(wantC))
	}
}

func sortedAns(m map[string]orAnswer) []string {
	var out []string
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s=%s/%s", k, v.state, v.gap))
	}
	sort.Strings(out)
	return out
}

func newOrWorld(t *testing.T, seed int64) *orWorld {
	t.Helper()
	w := &orWorld{t: t, s: open(t), rng: rand.New(rand.NewSource(seed)), clock: time.Date(2026, 1, 5, 6, 0, 0, 0, time.UTC), ctx: context.Background()}
	w.s.now = func() time.Time { return w.clock }
	w.s.SetHistory(HistoryOptions{Enabled: true})
	w.start = w.now()
	for i := 0; i < orHosts; i++ {
		h := &orHost{name: fmt.Sprintf("h%d", i), tenant: []string{"t1", "t2"}[i%2], present: true, open: map[int]*orEp{}}
		for p := 0; p < orPkgs; p++ {
			h.inst[p] = w.rng.Intn(orMaxVer + 1)
		}
		for c := 0; c < orCtrs; c++ {
			h.ctr[c] = w.rng.Intn(orDigests + 1)
		}
		w.hosts = append(w.hosts, h)
	}
	for k := 0; k < orDigests; k++ {
		w.digs = append(w.digs, &orDigest{open: map[int]*orEp{}})
	}
	return w
}

func runOracle(t *testing.T, seed int64, steps int) *orWorld {
	w := newOrWorld(t, seed)
	w.snapshot()
	if _, err := w.s.SnapshotDaily(w.ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < steps; i++ {
		w.steps = i
		w.clock = w.clock.Add(time.Duration(1+w.rng.Intn(36)) * time.Hour).Add(time.Duration(w.rng.Intn(3000)) * time.Second)
		switch r := w.rng.Intn(100); {
		case r < 30:
			w.snapshot()
		case r < 68:
			w.hostScan()
		case r < 96:
			w.imageScan()
		default:
			w.sweep()
		}
		if i%25 == 24 {
			if bad, err := w.s.VerifyHistory(w.ctx); err != nil || len(bad) > 0 {
				t.Fatalf("step %d: VerifyHistory %v %v", i, bad, err)
			}
		}
	}
	return w
}

func TestHistoryOracle(t *testing.T) {
	t.Parallel()
	for _, seed := range []int64{1, 2, 3, 4, 5, 6, 7} {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			w := runOracle(t, seed, 300)
			var open, unknown, cOpen int
			for n := 0; n < 700; n++ {
				h := w.hosts[w.rng.Intn(orHosts)]
				cve, d := w.rng.Intn(orCVEs), w.randDate()
				for _, mode := range []HistMode{HistKnown, HistExposed} {
					w.compareHost(h, cve, d, mode, AllScope)
					if a := w.hostAnswer(h, cve, d, mode); a.state == HistOpen {
						open++
					} else if a.state == HistUnknown {
						unknown++
					}
					for _, a := range w.ctrAnswers(h, cve, d, mode) {
						if a.state == HistOpen {
							cOpen++
						}
					}
				}
			}
			if open < 50 || unknown < 20 || cOpen < 50 {
				t.Fatalf("oracle too weak: %d open, %d unknown, %d container open", open, unknown, cOpen)
			}
			for n := 0; n < 120; n++ {
				cve, d := w.rng.Intn(orCVEs), w.randDate()
				for _, mode := range []HistMode{HistKnown, HistExposed} {
					w.compareFleet(cve, d, mode, AllScope, nil)
					w.compareFleet(cve, d, mode, TenantScope("t1"), map[string]bool{"t1": true})
					w.compareFleet(cve, d, mode, TenantScope("t2", "nope"), map[string]bool{"t2": true})
					w.compareFleet(cve, d, mode, TenantScope("nope"), map[string]bool{})
				}
			}
			if _, err := w.s.HistoryAsOf(w.ctx, TenantScope("nope"), HistAsOfQuery{Vuln: "x", At: w.clock, Host: "h0"}); err != ErrHostNotVisible {
				t.Fatalf("foreign tenant host: %v", err)
			}
			if _, err := w.s.HistoryAsOf(w.ctx, Scope{}, HistAsOfQuery{Vuln: "x", At: w.clock}); err != nil {
				t.Fatal(err)
			}
			t.Logf("seed %d: %d lives, %d image lives, %d changes, answers open=%d unknown=%d container-open=%d", seed,
				w.count(`finding_life`), w.count(`image_life`), w.count(`pkg_changes`), open, unknown, cOpen)
		})
	}
}

func (w *orWorld) count(tbl string) int { return histCount(w.t, w.s, `SELECT COUNT(*) FROM `+tbl) }

// TestHistoryOracleNowMatchesScan: right after every scan the answer for "now"
// equals what the scan showed, for the host, in known mode.
func TestHistoryOracleNowMatchesScan(t *testing.T) {
	t.Parallel()
	w := newOrWorld(t, 99)
	w.snapshot()
	for i := 0; i < 120; i++ {
		w.steps = i
		w.clock = w.clock.Add(time.Duration(1+w.rng.Intn(20)) * time.Hour)
		if w.rng.Intn(3) == 0 {
			w.snapshot()
		}
		w.hostScan()
		for _, h := range w.hosts {
			if !h.present || h.firstScan == 0 {
				continue
			}
			for j := 0; j < orCVEs; j++ {
				a := w.hostAnswer(h, j, w.now(), HistKnown)
				if (h.open[j] != nil) != (a.state == HistOpen) {
					t.Fatalf("oracle self-check: step %d host %s cve %d open=%v answer=%v", i, h.name, j, h.open[j] != nil, a)
				}
			}
		}
		h := w.hosts[w.rng.Intn(orHosts)]
		if h.present {
			w.compareHost(h, w.rng.Intn(orCVEs), w.now(), HistKnown, AllScope)
		}
	}
}
