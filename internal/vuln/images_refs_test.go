package vuln

import (
	"context"
	"fmt"
	"testing"
	"time"

	"patchsight/internal/store"
)

func finding() []store.Finding {
	return []store.Finding{{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}
}

// bogusHost reports n containers whose references name repositories that sort
// before "real" and do not hold the digest.
func bogusHost(name string, n int, c byte) store.HostSnapshot {
	h := store.HostSnapshot{Name: name, ZabbixID: name, ContainersKnown: true}
	for i := 0; i < n; i++ {
		b := hostWith(name, fmt.Sprintf("registry:5000/aa%04d", i), c)
		b.Containers[0].Name = fmt.Sprintf("c%04d", i)
		h.Containers = append(h.Containers, b.Containers[0])
	}
	return h
}

// One host that names three bogus repositories (sorting first) must not keep the
// digest unscanned for another host that runs it from the real repository.
func TestImageBogusRefsDoNotBlockVictim(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	d := digest('a')
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("victim", "registry:5000/real", 'a'), bogusHost("attacker", 3, 'a')}); err != nil {
		t.Fatal(err)
	}
	fail := map[string]bool{}
	for i := 0; i < 3; i++ {
		fail[fmt.Sprintf("registry:5000/aa%04d@%s", i, d)] = true
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)}, fail: fail, out: finding()}
	secScanner(st, eng, &clock).Once(ctx)
	tried := false
	for _, c := range eng.calls {
		tried = tried || c == "registry:5000/real@"+d
	}
	if !tried {
		t.Fatalf("the victim's reference was not tried: %v", eng.calls)
	}
	v, _, _ := st.GetHost(ctx, "victim")
	if got := v.ContainerViews[0]; got.Scan != store.ImageScanned || got.Total != 1 {
		t.Errorf("victim: %+v", got)
	}
}

// A host with many bogus references cannot make one pass pull more than the bound,
// and the other host still gets its scan within a few passes.
func TestImageManyBogusRefsBoundedPerPass(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	d := digest('a')
	const n = 1000
	fail := map[string]bool{}
	for i := 0; i < n; i++ {
		fail[fmt.Sprintf("registry:5000/aa%04d@%s", i, d)] = true
	}
	// the attacker's digest 'b' has bogus references only: no scan can succeed
	snapA := bogusHost("attacker", n, 'a')
	snapB := bogusHost("attacker2", n, 'b')
	for i := 0; i < n; i++ {
		fail[fmt.Sprintf("registry:5000/aa%04d@%s", i, digest('b'))] = true
	}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("victim", "registry:5000/real", 'a'), snapA, snapB}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)}, fail: fail, out: finding()}
	sc := secScanner(st, eng, &clock)
	for pass := 1; pass <= 3; pass++ {
		eng.calls = nil
		sc.Once(ctx)
		perDigest := map[string]int{}
		for _, c := range eng.calls {
			perDigest[c[len(c)-71:]]++
		}
		for dg, k := range perDigest {
			if k > maxRefsPerDigest {
				t.Fatalf("pass %d: %d scans of %s, bound is %d", pass, k, dg, maxRefsPerDigest)
			}
		}
		clock = clock.Add(time.Minute)
	}
	v, _, _ := st.GetHost(ctx, "victim")
	if got := v.ContainerViews[0]; got.Scan != store.ImageScanned {
		t.Errorf("victim not scanned after 3 passes: %+v", got)
	}
	// the bogus-only digest is still being worked through: not a stored digest-wide failure yet
	a, _, _ := st.GetHost(ctx, "attacker2")
	if got := a.ContainerViews[0]; got.Scan == store.ImageScanned {
		t.Errorf("a digest that no reference scans shows as scanned: %+v", got)
	}
}

// A reference that failed is skipped until its retry time, then the next untried
// reference of the digest is tried; a new reference of a digest that failed before is
// tried without waiting for the digest-wide retry time.
func TestImageNewRefTriedAfterDigestFailure(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	d := digest('a')
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/aa", 'a')}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)}, fail: map[string]bool{"registry:5000/aa@" + d: true}, out: finding()}
	sc := secScanner(st, eng, &clock)
	sc.Once(ctx)
	if len(eng.calls) != 1 {
		t.Fatalf("calls: %v", eng.calls)
	}
	clock = clock.Add(time.Minute)
	eng.calls = nil
	sc.Once(ctx)
	if len(eng.calls) != 0 {
		t.Fatalf("a failed reference was tried again within its wait: %v", eng.calls)
	}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/aa", 'a'), hostWith("h2", "registry:5000/real", 'a')}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if len(eng.calls) != 1 || eng.calls[0] != "registry:5000/real@"+d {
		t.Fatalf("the new reference was not tried alone: %v", eng.calls)
	}
	v, _, _ := st.GetHost(ctx, "h2")
	if got := v.ContainerViews[0]; got.Scan != store.ImageScanned {
		t.Errorf("h2: %+v", got)
	}
}
