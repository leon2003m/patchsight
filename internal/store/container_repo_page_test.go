package store

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestContainerRepoPageEqualsTheGoSort: the page of image groups chosen in SQL equals the old path (read every
// container, group and sort in Go) for every sort key and direction, several pages, every scope and a filter.
func TestContainerRepoPageEqualsTheGoSort(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := perfWorld(t)
	ctx := context.Background()
	// language findings in an image that no assessment touches
	dg := "sha256:" + fmt.Sprintf("%064d", 3)
	var fs []Finding
	for c := 0; c < 8; c++ {
		f := Finding{Pkg: fmt.Sprintf("lib%d", c), Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", 100+c), Severity: []string{"HIGH", "LOW", "CRITICAL"}[c%3], Status: "affected", Title: "img", FixedVersion: "2"}
		if c%2 == 0 {
			f.Ecosystem, f.Path = "npm", "/app/node_modules/x"
		}
		fs = append(fs, f)
	}
	if err := s.SaveImageScan(ctx, dg, "reg.example/team/app3@"+dg, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { useContainerRepoSQL, useContainerCountsStored = true, true })
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("zzz")} {
		for _, key := range []string{"", "name", "digest", "hosts", "containers", "scan", "scanned", "findings", "actnow", "digests", "bogus"} {
			for _, desc := range []bool{false, true} {
				for _, pg := range [][2]int{{0, 2}, {2, 2}, {1, 100}, {5000, 5}} {
					for _, q := range []string{"", "app"} {
						f := ContainerFilter{Query: q, Sort: key, Desc: desc, Offset: pg[0], Limit: pg[1]}
						useContainerRepoSQL, useContainerCountsStored = false, false
						want, err := s.ContainerInventoryScoped(ctx, sc, f)
						useContainerRepoSQL, useContainerCountsStored = true, true
						if err != nil {
							t.Fatal(err)
						}
						got, err := s.ContainerInventoryScoped(ctx, sc, f)
						if err != nil {
							t.Fatal(err)
						}
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("%v sort %q desc %v page %v q %q:\n got %+v\nwant %+v", sc.json(), key, desc, pg, q, got, want)
						}
					}
				}
			}
		}
	}
}

// TestImageRepoColumnEqualsImageRepo: the SQL of the migration that fills containers.image_repo is ImageRepo(image_ref).
func TestImageRepoColumnEqualsImageRepo(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := open(t)
	refs := []string{"", "a", "a:1", "a@sha256:abc", "a:1@sha256:abc", "host:5000/a", "host:5000/a:tag", "host:5000/a:tag@sha256:x", "x/y/z:1.2:3",
		"a:", ":1", "/", "///", "a/::", "@x", "a/b@", "r/app:1", "reg.example/team/app1:1.0", "ünï/çode:ü", "a:b/c", "a:b/c:d"}
	if _, err := s.db.Exec(`INSERT INTO hosts(name, zabbix_id, updated_at) VALUES ('h','1','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	for i, r := range refs {
		if _, err := s.db.Exec(`INSERT INTO containers(host, name, image_ref, image_digest, compose_project, state) VALUES ('h', ?, ?, '', '', 'running')`, string(rune('a'+i)), r); err != nil {
			t.Fatal(err)
		}
	}
	// the UPDATE of the migration (written for the rows that exist when it runs) gives the same names as ImageRepo
	b, err := migrationsFS.ReadFile("migrations/0189_list_paging_sql.sql")
	if err != nil {
		t.Fatal(err)
	}
	var upd string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "UPDATE containers SET image_repo") {
			upd = l
		}
	}
	if upd == "" {
		t.Fatal("no UPDATE of image_repo in the migration")
	}
	if _, err := s.db.Exec(`UPDATE containers SET image_repo=''`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(upd); err != nil {
		t.Fatal(err)
	}
	for _, r := range refs {
		var got string
		if err := s.db.QueryRow(`SELECT image_repo FROM containers WHERE image_ref=? LIMIT 1`, r).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := ImageRepo(r); got != want {
			t.Errorf("ref %q: SQL %q, Go %q", r, got, want)
		}
	}
}
