package store

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// run is the flag of image_life that the SLA indexes use (migration 0145): the lives of a digest that an open
// container deployment runs.
func (e *imgEnv) runOf(dig string) (run, total int) {
	e.t.Helper()
	run = e.count(`SELECT COUNT(*) FROM image_life l JOIN hist_digests d ON d.id=l.digest_id WHERE d.digest=? AND l.run=1`, dig)
	total = e.count(`SELECT COUNT(*) FROM image_life l JOIN hist_digests d ON d.id=l.digest_id WHERE d.digest=?`, dig)
	return
}

func (e *imgEnv) listKeys(f OverdueFilter) string {
	e.t.Helper()
	var b strings.Builder
	for _, r := range e.list(AllScope, f) {
		fmt.Fprintf(&b, "%s/%s/%s/%s ", r.VulnID, r.Pkg, r.Digest, r.Fixed)
	}
	return b.String()
}

// Running and retired digests side by side: the lives of a retired digest have run=0, a new scan of a retired digest
// opens lives with run=0, a redeploy sets run=1 on all of them again. The SLA views count only the running ones
// and give the same answer by the sorted path and by the walk of an index.
func TestImageLifeRunFollowsDeployments(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	a, b, c := imgDig(1), imgDig(2), imgDig(3)
	e.snap(host("h1", ctr("web", a, "r/a", ""), ctr("db", b, "r/b", ""), ctr("job", c, "r/c", "")))
	e.scan(a, nil, ifnd("CVE-1", "liba", "1", "CRITICAL", "2"), ifnd("CVE-2", "libb", "1", "HIGH", "2"), lowImg("CVE-3", "libc"))
	e.scan(b, nil, ifnd("CVE-4", "libd", "1", "CRITICAL", "2"), ifnd("CVE-2", "libb", "1", "HIGH", "3"))
	e.scan(c, nil, ifnd("CVE-5", "libe", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(40 * day)
	for _, d := range []string{a, b, c} {
		if r, n := e.runOf(d); r != n || n == 0 {
			t.Fatalf("running digest %s: run %d of %d", d, r, n)
		}
	}
	e.verify("all running")
	if o := e.overdue(AllScope); o.Total != 5 {
		t.Fatalf("all running: %+v", o)
	}
	// b and c retire
	e.snap(host("h1", ctr("web", a, "r/a", "")))
	for _, d := range []string{b, c} {
		if r, n := e.runOf(d); r != 0 || n == 0 {
			t.Fatalf("retired digest %s: run %d of %d", d, r, n)
		}
	}
	e.verify("retired")
	if o := e.overdue(AllScope); o.Total != 2 {
		t.Fatalf("one running: %+v", o)
	}
	// a scan of a retired digest opens its new life with run=0 and counts nowhere
	e.scan(b, nil, ifnd("CVE-4", "libd", "1", "CRITICAL", "2"), ifnd("CVE-2", "libb", "1", "HIGH", "3"), ifnd("CVE-6", "libf", "1", "CRITICAL", "2"))
	if r, n := e.runOf(b); r != 0 || n != 3 {
		t.Fatalf("scan of a retired digest: run %d of %d", r, n)
	}
	e.verify("scan while retired")
	e.sameByWalk("retired", 2, a)
	// redeploy of b: every life of b, the new one too, runs again; the lives of c stay out
	e.snap(host("h1", ctr("web", a, "r/a", ""), ctr("db2", b, "r/b", "")))
	if r, n := e.runOf(b); r != n || n != 3 {
		t.Fatalf("redeploy: run %d of %d", r, n)
	}
	if r, _ := e.runOf(c); r != 0 {
		t.Fatalf("c still retired: run %d", r)
	}
	e.verify("redeploy")
	if o := e.overdue(AllScope); o.Total != 4 {
		t.Fatalf("redeployed: %+v", o)
	}
	e.sameByWalk("redeployed", 4, a+" "+b)
	// a second container of the digest: when the first one leaves, the lives keep run=1
	e.snap(host("h1", ctr("web", a, "r/a", ""), ctr("db2", b, "r/b", ""), ctr("db3", b, "r/b", "")))
	e.snap(host("h1", ctr("web", a, "r/a", ""), ctr("db3", b, "r/b", "")))
	if r, n := e.runOf(b); r != n {
		t.Fatalf("one container left: run %d of %d", r, n)
	}
	e.verify("two containers")
}

func sorted(s string) string {
	f := strings.Fields(s)
	sort.Strings(f)
	return strings.Join(f, " ")
}

// sameByWalk: every sort key, both directions, gives want rows by the sorted path and by the walk of an index, the
// same rows, and only the digests in digests appear.
func (e *imgEnv) sameByWalk(step string, want int, digests string) {
	e.t.Helper()
	for _, key := range []string{"cve", "pkg", "fixed", "where"} {
		for _, desc := range []bool{false, true} {
			f := OverdueFilter{Tier: -1, Sort: key, Desc: desc, Limit: 50}
			plain := e.listKeys(f)
			f.forceWalk = true
			walk := e.listKeys(f)
			if n := len(strings.Fields(plain)); n != want {
				e.t.Errorf("%s, sort %s desc=%v: %d rows, want %d: %q", step, key, desc, n, want, plain)
			}
			if sorted(walk) != sorted(plain) { // rows with an equal key may come in another order
				e.t.Errorf("%s, sort %s desc=%v: walk %q, sorted %q", step, key, desc, walk, plain)
			}
			for _, w := range strings.Fields(plain) {
				if !strings.Contains(digests, strings.Split(w, "/")[2]) {
					e.t.Errorf("%s, sort %s: a digest that does not run: %q", step, key, w)
				}
			}
		}
	}
}

// VerifyHistory finds a run flag that disagrees with the deployments.
func TestVerifyHistoryFindsWrongRun(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	a, b := imgDig(1), imgDig(2)
	e.snap(host("h1", ctr("web", a, "r/a", ""), ctr("db", b, "r/b", "")))
	e.scan(a, nil, ifnd("CVE-1", "liba", "1", "CRITICAL", "2"))
	e.scan(b, nil, ifnd("CVE-2", "libb", "1", "CRITICAL", "2"))
	e.snap(host("h1", ctr("web", a, "r/a", "")))
	e.verify("clean")
	for _, q := range []string{
		`UPDATE image_life SET run=0 WHERE digest_id=(SELECT id FROM hist_digests WHERE digest='` + a + `')`,
		`UPDATE image_life SET run=1 WHERE digest_id=(SELECT id FROM hist_digests WHERE digest='` + b + `')`,
	} {
		if _, err := e.s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
		if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) == 0 {
			t.Fatalf("%s: no violation (%v)", q, err)
		}
		if _, err := e.s.db.Exec(`UPDATE image_life SET run=EXISTS (SELECT 1 FROM container_deploy x WHERE x.digest_id=image_life.digest_id AND x.to_at IS NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	e.verify("restored")
}
