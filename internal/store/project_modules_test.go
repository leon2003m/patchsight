package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type findingsCounter struct {
	querier
	n int
}

func (c *findingsCounter) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if strings.Contains(q, "FROM findings") {
		c.n++
	}
	return c.querier.QueryContext(ctx, q, args...)
}

// The findings of a host are read once, however many projects it runs.
func TestProjectModuleCountsReadFindingsOncePerHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var links []ProjectLink
	for _, h := range []string{"web1", "web2"} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO hosts(name, zabbix_id, updated_at) VALUES (?1, ?1, '2026-12-01T00:00:00Z')`, h); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
VALUES (?,'golang','example.com/a','v1.0.0','','CVE-2026-1','HIGH','','affected','','','','')`, h); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			links = append(links, ProjectLink{Host: h, Repo: "org/app" + strconv.Itoa(i), Path: "/opt/app", Source: LinkConfig,
				Deps: []ProjectDep{{Ecosystem: "golang", Name: "example.com/a", Version: "v1.0.0", File: "go.mod"}}})
		}
	}
	if err := s.SaveProjectLinks(ctx, links); err != nil {
		t.Fatal(err)
	}
	c := &findingsCounter{querier: s.db}
	s.txq = c
	defer func() { s.txq = nil }()
	ms, err := s.projectModules(ctx, AllScope, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 6 || c.n != 2 {
		t.Fatalf("%d modules, %d reads of findings", len(ms), c.n)
	}
	for _, m := range ms {
		if m.Open != 1 {
			t.Errorf("open: %+v", m)
		}
	}
}
