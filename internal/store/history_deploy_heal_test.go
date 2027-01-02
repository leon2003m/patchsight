package store

import (
	"os"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// A host whose container hash is stored but that has no container_deploy rows
// (written by a build before the container hook existed) is healed by the next
// snapshot: baseline rows, no event, and VerifyHistory passes.
func TestHistoryDeployHealsHostWithHashButNoRows(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(0), imgDig(1)
	c1 := inventory.Container{Name: "web-01", ImageRef: "r/a:1", ImageDigest: d1, State: "running"}
	c2 := inventory.Container{Name: "web-02", ImageRef: "r/b:1", ImageDigest: d2, State: "running"}
	e.snap(host("host001.example.org", c1, c2))
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 2 {
		t.Fatalf("open deployments after the first snapshot = %d, want 2", n)
	}
	// the damage: hash stays, rows are gone
	if _, err := e.s.db.Exec(`DELETE FROM container_deploy WHERE container = 'web-01'`); err != nil {
		t.Fatal(err)
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) == 0 {
		t.Fatalf("VerifyHistory must report the missing deployments: %v %v", bad, err)
	}
	e.tick()
	e.snap(host("host001.example.org", c1, c2))
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 2 {
		t.Fatalf("open rows after heal = %d, want 2", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(deploys),0) FROM daily_host_activity`); n != 0 {
		t.Fatalf("healing counted %d deploy events, want 0", n)
	}
	e.verify("after heal")
	// a second snapshot changes nothing
	rows := e.imgHistRows()
	e.tick()
	e.snap(host("host001.example.org", c1, c2))
	if got := e.imgHistRows(); got != rows {
		t.Fatalf("rows changed on a steady snapshot: %d -> %d", rows, got)
	}
}

// The repair migration writes the baseline rows for such a host from the
// current containers.
func TestRepairMigrationWritesContainerDeploy(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	c1 := inventory.Container{Name: "web-01", ImageRef: "r/a:1", ImageDigest: imgDig(0), State: "running"}
	e.snap(host("host001.example.org", c1))
	if _, err := e.s.db.Exec(`DELETE FROM container_deploy`); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("migrations/0072_repair_container_deploy.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "container_deploy") {
		t.Fatal("migration text")
	}
	for i := 0; i < 2; i++ { // idempotent
		if _, err := e.s.db.Exec(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL AND from_after = 0`); n != 1 {
		t.Fatalf("rows after repair = %d, want 1", n)
	}
	e.verify("after repair")
}
