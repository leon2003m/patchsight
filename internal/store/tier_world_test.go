package store

import (
	"context"
	"testing"
)

// requireTierCoverage fails when the test world cannot prove the tier "watch": it needs
// Watch groups and image findings, KEV groups without a fix (they stay in "now"), and
// the kernel findings of a system container, which have rows in findings but no group.
func requireTierCoverage(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	count := func(q string) int {
		var n int
		if err := s.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range []struct{ what, q string }{
		{"watch host groups", `SELECT COUNT(*) FROM finding_groups WHERE tier_rank=3`},
		{"watch image findings", `SELECT COUNT(*) FROM image_findings WHERE tier_rank=3`},
		{"kev host groups without a fix (any tier)", `SELECT COUNT(*) FROM finding_groups WHERE kev=1 AND fixed_version=''`},
		{"now host groups with a fix", `SELECT COUNT(*) FROM finding_groups WHERE tier_rank=0 AND fixed_version<>''`},
		{"kernel findings of a system container", `SELECT COUNT(*) FROM findings f JOIN hosts h ON h.name=f.host WHERE h.virt_container='lxc' AND f.pkg GLOB 'linux-image-*'`},
	} {
		if count(c.q) == 0 {
			t.Fatalf("the test world has no %s: the tier is not tested", c.what)
		}
	}
	if n := count(`SELECT COUNT(*) FROM finding_groups g JOIN hosts h ON h.name=g.host WHERE h.virt_container='lxc' AND g.pkg GLOB 'linux-image-*'`); n != 0 {
		t.Fatalf("%d kernel groups of a system container are in finding_groups", n)
	}
}
