package proprank

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// liveSource is a Source whose data the test changes; Version is its fingerprint
// (the real Provider has the feeds' refresh time in it).
type liveSource struct {
	mu       sync.Mutex
	version  int
	kev      map[string]bool
	epss     map[string]float64
	exposure map[string]string
}

func (s *liveSource) Signals(_ context.Context, cves, hosts []string) (Signals, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := Signals{KEVState: FeedOK, KEVDate: "2026-11-11", EPSSState: FeedOK, EPSSDate: "2026-11-12",
		KEV: map[string]bool{}, EPSS: map[string]float64{}, Exposure: map[string]string{}, ExposureOn: true, ExposureGenerated: "2026-11-12T10:00:00Z"}
	for _, c := range cves {
		if s.kev[c] {
			sig.KEV[c] = true
		}
		if e, ok := s.epss[c]; ok {
			sig.EPSS[c] = e
		}
	}
	for _, h := range hosts {
		if l, ok := s.exposure[h]; ok {
			sig.Exposure[h] = l
		}
	}
	return sig, nil
}

func (s *liveSource) Fingerprint(context.Context, []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprint(s.version), nil
}

func (s *liveSource) change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
	s.version++
}

var storedVectors = [][4]string{
	{"network", "none", "none", "code-exec"}, {"local", "low", "none", "privesc"}, {"adjacent", "none", "required", "dos"},
	{"network", "low", "none", "info-leak"}, {"local", "high", "none", "dos"},
}

// fleet saves a random scan for each of the hosts h0..h(n-1) and syncs its proposal.
func fleet(t *testing.T, st *store.Store, r *rand.Rand, n int) []string {
	t.Helper()
	var hosts []string
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("h%02d", i)
		hosts = append(hosts, h)
		scan(t, st, r, h)
	}
	return hosts
}

func scan(t *testing.T, st *store.Store, r *rand.Rand, host string) {
	t.Helper()
	ctx := context.Background()
	var fs []store.Finding
	pkgs := []string{"curl", "openssl", "bash", "linux-image-6.1.0-18-amd64", "libc6"}
	for i, k := 0, 1+r.Intn(6); i < k; i++ {
		v := storedVectors[r.Intn(len(storedVectors))]
		fixed := "2"
		switch r.Intn(5) {
		case 0:
			fixed = "0.5" // not newer than installed: unclear
		case 1:
			fixed = ""
		}
		fs = append(fs, store.Finding{Pkg: pkgs[r.Intn(len(pkgs))], Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%d", r.Intn(30)),
			Severity: []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}[r.Intn(4)], FixedVersion: fixed, Status: "fixed", Title: "t",
			AttackVector: v[0], PrivRequired: v[1], UserInteraction: v[2], Impact: v[3], RemoteUnauth: v[0] == "network" && v[1] == "none"})
	}
	if err := st.SaveScan(ctx, host, fmt.Sprint(r.Int()), "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncProposals(ctx, host, ""); err != nil {
		t.Fatal(err)
	}
}

// fresh ranks the open proposals from scratch, the reference.
func fresh(t *testing.T, st *store.Store, src Source) []Item {
	t.Helper()
	ctx := context.Background()
	open, err := st.ListOpenProposalsScoped(ctx, store.AllScope, 100000)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signalsOf(ctx, st, src, open)
	if err != nil {
		t.Fatal(err)
	}
	return Sort(open, sig)
}

// sameAsFresh proves that the stored ranks, read through the list, equal a fresh ranking.
func sameAsFresh(t *testing.T, st *store.Store, src Source, step string) []Item {
	t.Helper()
	want := fresh(t, st, src)
	got, total, err := Page(context.Background(), st, src, nil, store.AllScope, false, 100000, 0)
	if err != nil {
		t.Fatal(step, err)
	}
	if total != len(want) || len(got) != len(want) {
		t.Fatalf("%s: stored list has %d/%d, fresh %d", step, len(got), total, len(want))
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Rank != want[i].Rank || got[i].OpenTotal != want[i].OpenTotal {
			t.Fatalf("%s: position %d: stored %d (rank %d of %d), fresh %d (rank %d of %d)", step, i,
				got[i].ID, got[i].Rank, got[i].OpenTotal, want[i].ID, want[i].Rank, want[i].OpenTotal)
		}
		if !sameKeys(got[i].Keys, want[i].Keys) || got[i].Reason() != want[i].Reason() {
			t.Fatalf("%s: proposal %d: stored keys %+v, fresh %+v", step, got[i].ID, *got[i].Keys, *want[i].Keys)
		}
		if len(got[i].Targets) != len(want[i].Targets) {
			t.Fatalf("%s: proposal %d targets not loaded", step, got[i].ID)
		}
		// Of reports the same rank for one proposal
		of, err := Of(context.Background(), st, src, nil, store.AllScope, want[i].Proposal)
		if err != nil || of.Rank != want[i].Rank || !sameKeys(of.Keys, want[i].Keys) {
			t.Fatalf("%s: Of(%d) = rank %d, %v", step, want[i].ID, of.Rank, err)
		}
	}
	return want
}

// sameKeys compares Keys including the unexported ordering values.
func sameKeys(a, b *Keys) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	if (x.MaxEPSS == nil) != (y.MaxEPSS == nil) || x.MaxEPSS != nil && *x.MaxEPSS != *y.MaxEPSS {
		return false
	}
	x.MaxEPSS, y.MaxEPSS = nil, nil
	return x == y
}

func orderOf(items []Item) []int64 { return ids(items) }

// The stored ranks equal a fresh ranking after every kind of change of an input:
// a new scan (findings), the KEV and EPSS feeds, the exposure file, and the
// inventory (container type, apt candidates).
func TestStoredRankEqualsFreshAfterInputChanges(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := rand.New(rand.NewSource(7))
	src := &liveSource{kev: map[string]bool{}, epss: map[string]float64{}, exposure: map[string]string{}}
	var snaps []store.HostSnapshot
	for i := 0; i < 30; i++ {
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i)})
	}
	if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	hosts := fleet(t, st, r, 30)
	prev := orderOf(sameAsFresh(t, st, src, "initial"))
	if len(prev) < 20 {
		t.Fatalf("only %d open proposals, the fixture is too small", len(prev))
	}
	changed := func(step string) {
		t.Helper()
		now := orderOf(sameAsFresh(t, st, src, step))
		if slices.Equal(now, prev) {
			t.Errorf("%s did not change the order, the step proves nothing", step)
		}
		prev = now
	}

	src.change(func() {
		for i := 0; i < 30; i += 2 {
			src.kev[fmt.Sprintf("CVE-2026-%d", i)] = true
		}
	})
	changed("KEV refresh")

	src.change(func() {
		for i := 0; i < 30; i++ {
			src.epss[fmt.Sprintf("CVE-2026-%d", i)] = r.Float64()
		}
	})
	changed("EPSS refresh")

	src.change(func() {
		for i, h := range hosts {
			src.exposure[h] = []string{"internet", "dmz", "lan", "mgmt"}[i%4]
		}
	})
	changed("exposure file")

	// a new scan of some hosts changes their proposals (targets): the trigger drops their ranks
	for _, h := range hosts[:10] {
		scan(t, st, r, h)
	}
	changed("new findings")

	// the inventory refresh reports containers: kernel targets of a container count for no key
	var cs []store.HostSnapshot
	for i := 0; i < 30; i++ {
		cs = append(cs, store.HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i), VirtContainer: []string{"", "lxc"}[i%2]})
	}
	reScan := func() {
		for _, h := range hosts { // ReplaceSnapshot cascades over the findings of the hosts it rewrites
			scan(t, st, r, h)
		}
	}
	if err := st.ReplaceSnapshot(ctx, cs); err != nil {
		t.Fatal(err)
	}
	reScan()
	changed("container type + rescan")

	// an inventory refresh with only different apt candidates, nothing else
	for i := range cs {
		cs[i].Upgradable = []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}, {Name: "bash", Current: "1", Candidate: "2"}}
	}
	before := mustRankState(t, st)
	if err := st.ReplaceSnapshot(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if mustRankState(t, st).Epoch == before.Epoch {
		t.Error("apt candidates changed but the epoch did not")
	}
	sameAsFresh(t, st, src, "apt candidates")

	// the same refresh again changes no input: no epoch bump, ranks stay valid
	before = mustRankState(t, st)
	if err := st.ReplaceSnapshot(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if mustRankState(t, st).Epoch != before.Epoch {
		t.Error("an identical refresh bumped the epoch")
	}
	sameAsFresh(t, st, src, "identical refresh")
}

func mustRankState(t *testing.T, st *store.Store) store.RankState {
	t.Helper()
	s, err := st.RankState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Proposals that are approved, superseded or verified drop out of the ranks, and an
// approved proposal that is refused comes back open and ranked.
func TestStoredRankFollowsStateChanges(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := rand.New(rand.NewSource(3))
	src := &liveSource{kev: map[string]bool{}, epss: map[string]float64{}, exposure: map[string]string{}}
	hosts := fleet(t, st, r, 12)
	want := sameAsFresh(t, st, src, "initial")
	first := want[0]
	id, err := st.CreateProposalApproval(ctx, "admin", first.ID, first.Host, store.OSUpdateTemplate, "{}")
	if err != nil {
		t.Fatal(err)
	}
	after := sameAsFresh(t, st, src, "approved")
	if len(after) != len(want)-1 {
		t.Fatalf("approved proposal still ranked: %d of %d", len(after), len(want))
	}
	if err := st.FinishApproval(ctx, "system", id, "refused", 0, "kill switch"); err != nil {
		t.Fatal(err)
	}
	if back := sameAsFresh(t, st, src, "refused, open again"); len(back) != len(want) || back[0].ID != first.ID {
		t.Fatalf("refused proposal not back at its rank: %v", orderOf(back))
	}
	// a host without fixable findings supersedes its proposal
	if err := st.SaveScan(ctx, hosts[1], "x", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncProposals(ctx, hosts[1], ""); err != nil {
		t.Fatal(err)
	}
	sameAsFresh(t, st, src, "superseded")
}

// Ensure is idempotent and cheap when nothing changed: no rank row is rewritten.
func TestEnsureDoesNothingWhenNothingChanged(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fleet(t, st, rand.New(rand.NewSource(1)), 5)
	src := &liveSource{}
	if err := Ensure(ctx, st, src, 0); err != nil {
		t.Fatal(err)
	}
	s1 := mustRankState(t, st)
	time.Sleep(2 * time.Millisecond)
	if err := Ensure(ctx, st, src, 0); err != nil {
		t.Fatal(err)
	}
	if s2 := mustRankState(t, st); !s2.RankedAt.Equal(s1.RankedAt) {
		t.Error("a second Ensure ranked everything again")
	}
	// older than maxAge: a full re-rank
	time.Sleep(5 * time.Millisecond)
	if err := Ensure(ctx, st, src, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if s3 := mustRankState(t, st); !s3.RankedAt.After(s1.RankedAt) {
		t.Error("a rank older than maxAge was not refreshed")
	}
}
