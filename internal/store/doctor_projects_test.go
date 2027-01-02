package store

import (
	"context"
	"path/filepath"
	"testing"
)

// DoctorFacts reads the project links: not scanned until the scan marks them.
func TestDoctorFactsProjectLinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('web1', '1', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	l := ProjectLink{Host: "web1", Repo: "org/app", Path: "/opt/app", Source: LinkConfig, Files: []string{"go.mod"},
		Deps: []ProjectDep{{Ecosystem: "Go", Name: "example.com/a", Version: "v1.0.0", File: "go.mod"}}, ReadAt: "2026-12-01T00:00:00Z"}
	if err := s.SaveProjectLinks(ctx, []ProjectLink{l}); err != nil {
		t.Fatal(err)
	}
	get := func() DoctorProjectLink {
		t.Helper()
		f, err := s.DoctorFacts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.ProjectLinks) != 1 {
			t.Fatalf("links %+v", f.ProjectLinks)
		}
		return f.ProjectLinks[0]
	}
	g := get()
	if g.Scanned || g.Covered || g.Files != 1 || g.Deps != 1 || g.ReadAt != l.ReadAt || g.Reason == "" {
		t.Errorf("before the scan: %+v", g)
	}
	_, marks, err := s.ProjectDeps(ctx, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkProjectsScanned(ctx, "web1", marks); err != nil {
		t.Fatal(err)
	}
	if g := get(); !g.Scanned {
		t.Errorf("after the mark: %+v", g)
	}
}
