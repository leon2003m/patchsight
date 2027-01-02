package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func af(id, sev, av, priv, impact string, remote bool) Finding {
	return Finding{Pkg: "libx", Installed: "1", VulnID: id, Severity: sev, Status: "affected", Title: "t " + id,
		AttackVector: av, PrivRequired: priv, UserInteraction: UINone, Impact: impact, RemoteUnauth: remote}
}

func TestMigration0018OldImageFindings(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0017_attack_vector_host_ips.sql")
	db, _ := sql.Open("sqlite", "file:"+path)
	for _, q := range []string{
		`INSERT INTO image_scans(digest,ref,db_version,scanned_at,ok) VALUES ('d1','r@d1','db','x',1)`,
		`INSERT INTO image_findings(digest,pkg,installed,vuln_id,severity,fixed_version,status,title,url) VALUES ('d1','p','1','CVE-1','HIGH','','affected','t','')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0017: %v", err)
	}
	defer s.Close()
	var av, pr, ui, imp string
	var ru int
	if err := s.db.QueryRow(`SELECT attack_vector,priv_required,user_interaction,impact,remote_unauth FROM image_findings`).Scan(&av, &pr, &ui, &imp, &ru); err != nil {
		t.Fatal(err)
	}
	if av != Unknown || pr != Unknown || ui != Unknown || imp != Unknown || ru != 0 {
		t.Errorf("old row: %s %s %s %s %d", av, pr, ui, imp, ru)
	}
}

func combinedEnv(t *testing.T) *propEnv {
	t.Helper()
	e := newPropEnv(t)
	ctx := context.Background()
	snap := func(name, id string, cs ...inventory.Container) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: id, ContainersKnown: true, Containers: cs, Lang: &inventory.LangScan{},
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	c1 := ctr("web", digA, "r/web", "")
	c1.ComposeProject = "shop"
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		snap("a", "1", c1, ctr("web2", digA, "r/web", ""), ctr("wait", digB, "r/wait", ""), ctr("local", "", "", "no registry digest")),
		snap("b", "2", ctr("other", digA, "r/web", "")),
	}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a",
		af("CVE-H-LOCAL", "HIGH", VecLocal, PrivLow, ImpactPrivesc, false),
		fixedF(af("CVE-H-NOW", "MEDIUM", VecNetwork, PrivNone, ImpactCodeExec, true)),
		Finding{Pkg: "bash", Installed: "1", VulnID: "CVE-H-UNK", Severity: "LOW", Status: "affected", Title: "bash thing"})
	e.scan(t, "b", af("CVE-B-PLAN", "LOW", VecLocal, PrivLow, ImpactDoS, false))
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fixedF(af("CVE-C-NOW", "CRITICAL", VecNetwork, PrivNone, ImpactAuthBypass, true)),
		af("CVE-C-SOON", "HIGH", VecNetwork, PrivLow, ImpactInfoLeak, false),
		{Pkg: "libx", Installed: "1", VulnID: "CVE-C-UNK", Severity: "MEDIUM", Status: "affected", Title: "no vector"},
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func rowIDs(l CombinedList) string {
	var out []string
	for _, f := range l.Findings {
		loc := f.Host
		if f.Container != "" {
			loc += "/" + f.Container
		}
		out = append(out, f.VulnID+"@"+loc)
	}
	return strings.Join(out, " ")
}

func TestImageFindingsStoreAttackFields(t *testing.T) {
	t.Parallel()
	e := combinedEnv(t)
	d, _, _ := e.s.GetHost(context.Background(), "a")
	for _, v := range d.ContainerViews {
		if v.Name != "web" {
			continue
		}
		if v.Now != 1 || v.Total != 3 {
			t.Errorf("web: now=%d total=%d", v.Now, v.Total)
		}
		f := v.Findings[0]
		if f.VulnID != "CVE-C-NOW" || f.AttackVector != VecNetwork || f.Impact != ImpactAuthBypass || !f.RemoteUnauth || f.Priority() != TierNow {
			t.Errorf("first finding: %+v", f)
		}
		if u := v.Findings[2]; u.AttackVector != Unknown || u.Impact != Unknown || u.Priority() != TierSoon {
			t.Errorf("unknown finding: %+v", u)
		}
	}
}

func TestListCombined(t *testing.T) {
	t.Parallel()
	e := combinedEnv(t)
	ctx := context.Background()
	list := func(f CombinedFilter) CombinedList {
		t.Helper()
		l, err := e.s.ListCombined(ctx, f, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// One row per (host, container, finding): the image of "web" and "web2" on a and "other" on b gives 9 container rows.
	all := list(CombinedFilter{})
	if all.Total != 3+1+9 || len(all.Findings) != 13 {
		t.Fatalf("total %d: %s", all.Total, rowIDs(all))
	}
	// Default order: priority, severity, remote, impact, host, pkg, id. now: CRITICAL container rows before MEDIUM host row.
	if !strings.HasPrefix(rowIDs(all), "CVE-C-NOW@a/web CVE-C-NOW@a/web2 CVE-C-NOW@b/other CVE-H-NOW@a ") {
		t.Errorf("order: %s", rowIDs(all))
	}
	// Last: plan tier.
	if !strings.HasSuffix(rowIDs(all), "CVE-B-PLAN@b") {
		t.Errorf("order end: %s", rowIDs(all))
	}
	if c := all.Counts[TierNow]; c.Host != 1 || c.Container != 3 {
		t.Errorf("now counts %+v", c)
	}
	if c := all.Counts[TierPlan]; c.Host != 1 || c.Container != 0 {
		t.Errorf("plan counts %+v", c)
	}
	// Unknown vector: host bash + 3 container rows (CVE-C-UNK).
	if all.UnknownVector != 4 || all.UnknownImpact != 4 {
		t.Errorf("unknown %d %d", all.UnknownVector, all.UnknownImpact)
	}
	// Containers: web, web2, other scanned; wait pending, local skipped.
	if all.ContainersNotScanned != 2 {
		t.Errorf("not scanned %d", all.ContainersNotScanned)
	}
	if one := list(CombinedFilter{FindingFilter: FindingFilter{Host: "b"}}); one.ContainersNotScanned != 0 || one.Total != 4 {
		t.Errorf("host b: %d %d", one.ContainersNotScanned, one.Total)
	}

	// Location.
	h := list(CombinedFilter{Location: LocHost})
	if h.Total != 4 || strings.Contains(rowIDs(h), "/") {
		t.Errorf("host only: %s", rowIDs(h))
	}
	c := list(CombinedFilter{Location: LocContainer})
	if c.Total != 9 || strings.Contains(rowIDs(c), "CVE-H") {
		t.Errorf("container only: %s", rowIDs(c))
	}
	// Location info on the row.
	if f := c.Findings[0]; f.Container != "web" || f.ImageRef != "r/web:1" || f.ComposeProject != "shop" {
		t.Errorf("row %+v", f)
	}

	// Priority filter; counts ignore it, total honours it.
	p := list(CombinedFilter{Priority: TierNow})
	if p.Total != 4 || p.Counts[TierSoon].Container == 0 || strings.Contains(rowIDs(p), "CVE-C-SOON") {
		t.Errorf("priority now: %s %+v", rowIDs(p), p.Counts)
	}

	// Other filters apply to container rows too.
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Severity: "CRITICAL"}}); l.Total != 3 {
		t.Errorf("severity: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Host: "b"}}); l.Total != 4 {
		t.Errorf("host: %s", rowIDs(l))
	}
	l := list(CombinedFilter{FindingFilter: FindingFilter{Vector: VecNetwork, HideUnknown: true}})
	if l.Total != 7 || strings.Contains(rowIDs(l), "UNK") {
		t.Errorf("vector hide unknown: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Vector: VecNetwork}}); l.Total != 11 {
		t.Errorf("vector with unknown: %d %s", l.Total, rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Impact: ImpactAuthBypass, HideUnknown: true}}); l.Total != 3 {
		t.Errorf("impact: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{RemoteUnauth: true, HideUnknown: true}}); l.Total != 4 {
		t.Errorf("remote: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Query: "CVE-C-SOON"}}); l.Total != 3 {
		t.Errorf("query: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Query: "%"}}); l.Total != 0 {
		t.Errorf("wildcard matched: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Hosts: []string{"b"}}}); l.Total != 4 || l.ContainersNotScanned != 0 {
		t.Errorf("subnet hosts: %s", rowIDs(l))
	}
	if l := list(CombinedFilter{FindingFilter: FindingFilter{Hosts: []string{}}}); l.Total != 0 || l.ContainersNotScanned != 0 {
		t.Errorf("no hosts: %d", l.Total)
	}

	// Limit cuts the rows, not the total or counts.
	cut, err := e.s.ListCombined(ctx, CombinedFilter{}, 2)
	if err != nil || len(cut.Findings) != 2 || cut.Total != 13 {
		t.Errorf("limit: %d %d %v", len(cut.Findings), cut.Total, err)
	}

	// A failed re-scan hides the container rows and counts the containers as not scanned.
	if err := e.s.SaveImageScanFailure(ctx, digA, "r/web@"+digA, "boom"); err != nil {
		t.Fatal(err)
	}
	f := list(CombinedFilter{})
	if f.Total != 4 || f.ContainersNotScanned != 5 {
		t.Errorf("after failure: %d %d", f.Total, f.ContainersNotScanned)
	}
}

// The image "now" count follows Priority: unknown privileges count as none.
func TestImageNowCountUnknownPrivileges(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{ctr("web", digA, "r/web", "")}, Lang: &inventory.LangScan{},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fixedF(af("CVE-C-UNKPR", "CRITICAL", VecNetwork, Unknown, ImpactCodeExec, false)),
		fixedF(af("CVE-C-HIGHPR", "CRITICAL", VecNetwork, PrivHigh, ImpactCodeExec, false)),
	}); err != nil {
		t.Fatal(err)
	}
	d, _, _ := e.s.GetHost(ctx, "a")
	if len(d.ContainerViews) != 1 || d.ContainerViews[0].Now != 1 || d.ContainerViews[0].Total != 2 {
		t.Errorf("%+v", d.ContainerViews)
	}
}
