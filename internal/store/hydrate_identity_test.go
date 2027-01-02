package store

import (
	"context"
	"testing"
)

// A finding group rowid can be reused by another host between the page pick
// and the hydrate read: such a row must be dropped, not shown.
func TestHydrateRowsDropsReusedRowid(t *testing.T) {
	t.Parallel()
	e := combinedEnv(t)
	ctx := context.Background()
	var id int64
	var pkg, inst, eco string
	if err := e.s.db.QueryRow(`SELECT rowid,pkg,installed,ecosystem FROM finding_groups WHERE host='a' AND vuln_id='CVE-H-NOW'`).Scan(&id, &pkg, &inst, &eco); err != nil {
		t.Fatal(err)
	}
	pick := pageRow{src: 0, id: id, host: "a", pkg: pkg, vuln: "CVE-H-NOW", installed: inst, eco: eco}
	got, err := e.s.hydrateRows(ctx, AllScope, []pageRow{pick}, nil, nil)
	if err != nil || len(got) != 1 || got[0].Host != "a" {
		t.Fatalf("unchanged row: %v %v", got, err)
	}
	// the groups are rebuilt: the same rowid now holds another host's finding
	if _, err := e.s.db.Exec(`UPDATE finding_groups SET host='b', vuln_id='CVE-ZZ' WHERE rowid=?`, id); err != nil {
		t.Fatal(err)
	}
	got, err = e.s.hydrateRows(ctx, AllScope, []pageRow{pick}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("reused rowid leaked a foreign row: %+v", got)
	}
	// the scope is a second layer: a tenant that sees no host gets nothing
	pick2 := pageRow{src: 0, id: id, host: "b", pkg: pkg, vuln: "CVE-ZZ", installed: inst, eco: eco}
	if got, err = e.s.hydrateRows(ctx, TenantScope("nobody"), []pageRow{pick2}, nil, nil); err != nil || len(got) != 0 {
		t.Fatalf("out-of-scope row hydrated: %v %v", got, err)
	}
}

// The same for container pairs: the image finding rowid is reused.
func TestHydrateRowsDropsReusedImageFinding(t *testing.T) {
	t.Parallel()
	e := combinedEnv(t)
	ctx := context.Background()
	var id int64
	var pkg, inst string
	if err := e.s.db.QueryRow(`SELECT rowid,pkg,installed FROM image_findings WHERE vuln_id='CVE-C-NOW'`).Scan(&id, &pkg, &inst); err != nil {
		t.Fatal(err)
	}
	pick := pageRow{src: 1, host: "a", cont: "web", ifid: id, pkg: pkg, vuln: "CVE-C-NOW", installed: inst}
	got, err := e.s.hydrateRows(ctx, AllScope, []pageRow{pick}, nil, nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("unchanged pair: %v %v", got, err)
	}
	if _, err := e.s.db.Exec(`UPDATE image_findings SET vuln_id='CVE-OTHER' WHERE rowid=?`, id); err != nil {
		t.Fatal(err)
	}
	if got, err = e.s.hydrateRows(ctx, AllScope, []pageRow{pick}, nil, nil); err != nil || len(got) != 0 {
		t.Fatalf("reused image finding leaked: %v %v", got, err)
	}
}
