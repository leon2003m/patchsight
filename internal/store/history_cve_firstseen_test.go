package store

import "testing"

// The image life opens once per digest for the whole fleet. A tenant that
// deployed the digest later must not see a "first seen" before its own deploy.
func TestHistoryCVEFirstSeenIsPerScope(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(7)
	other := host("other", ctrOf("web", "r/x", d, ""))
	other.TenantID = "B"
	e.snap(other)
	e.scan(d, nil, ifnd("CVE-2026-9", "libz", "1", "HIGH", ""))
	e.tick()
	e.tick()
	mine := host("mine", ctrOf("web", "r/x", d, ""))
	mine.TenantID = "A"
	e.snap(other, mine)
	var from int64
	if err := e.s.db.QueryRow(`SELECT d.from_at FROM container_deploy d JOIN hist_hosts h ON h.id=d.host_id WHERE h.name='mine'`).Scan(&from); err != nil {
		t.Fatal(err)
	}
	tl, err := e.s.HistoryCVE(e.ctx, TenantScope("A"), "CVE-2026-9", HistKnown)
	if err != nil {
		t.Fatal(err)
	}
	if !tl.Found || tl.FirstSeen < from {
		t.Fatalf("first seen %d is before the tenant's own deployment %d", tl.FirstSeen, from)
	}
	all, err := e.s.HistoryCVE(e.ctx, AllScope, "CVE-2026-9", HistKnown)
	if err != nil {
		t.Fatal(err)
	}
	if all.FirstSeen >= from {
		t.Fatalf("global first seen %d should precede the later deployment %d", all.FirstSeen, from)
	}
}
