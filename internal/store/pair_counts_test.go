package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

// containerPairCounts reads the (CVE, digest) combinations that the pairs reach: the same counts as
// the sum over the containers of each host of the findings of the CVE in the image.
func TestContainerPairCountsEqualsRows(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", ContainersKnown: true, Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			Containers: []inventory.Container{ctr("web", digA, "r/web", ""), ctr("web2", digA, "r/web", ""), ctr("db", digB, "r/db", "")}},
		{Name: "b", ZabbixID: "2", ContainersKnown: true, Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			Containers: []inventory.Container{ctr("web3", digA, "r/web", "")}},
	}); err != nil {
		t.Fatal(err)
	}
	fixed := func(f Finding, v string) Finding { f.FixedVersion = v; return f }
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fixed(af("CVE-1", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		af("CVE-2", "HIGH", VecLocal, PrivLow, ImpactDoS, false),
		fixed(af("CVE-3", "LOW", VecLocal, PrivLow, ImpactDoS, false), "3")}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SaveImageScan(ctx, digB, "r/db@"+digB, "db", 0, []Finding{
		fixed(af("CVE-1", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		fixed(af("CVE-4", "HIGH", VecLocal, PrivLow, ImpactDoS, false), "3")}); err != nil {
		t.Fatal(err)
	}
	var pairs [][2]string
	for _, v := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-none"} {
		for _, h := range []string{"a", "b", "none"} {
			pairs = append(pairs, [2]string{v, h})
		}
	}
	for _, fix := range []string{"", FixAvailable, FixNone} {
		f := CombinedFilter{FindingFilter: FindingFilter{scope: AllScope}, Fix: fix}
		got, err := e.s.containerPairCounts(ctx, f, pairs)
		if err != nil {
			t.Fatal(err)
		}
		cond := map[string]string{"": "1", FixAvailable: "i.fixed_version<>''", FixNone: "i.fixed_version=''"}[fix]
		twice := false
		for _, p := range pairs {
			var want int
			if err := e.s.db.QueryRow(`SELECT COUNT(*) FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 JOIN image_findings i ON i.digest=c.image_digest AND i.vuln_id=?1 WHERE c.host=?2 AND c.scan_ref<>'' AND `+cond, p[0], p[1]).Scan(&want); err != nil { // #nosec G202 -- constant test fragments
				t.Fatal(err)
			}
			if got[p] != want {
				t.Errorf("fix %q pair %v: got %d, want %d", fix, p, got[p], want)
			}
			twice = twice || want > 1
		}
		if fix == "" && !twice {
			t.Fatal("no pair counts a container twice")
		}
	}
}
