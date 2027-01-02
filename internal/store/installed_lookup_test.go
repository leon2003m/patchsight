package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// The fleet lookups by name find the OS packages (name or source name) and the
// language packages of the visible hosts, without case. A host whose language
// list is unknown contributes nothing.
func TestInstalledByNameScoped(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	lang := &inventory.LangScan{GeneratedAt: time.Date(2026, 11, 8, 3, 0, 0, 0, time.UTC), Packages: []inventory.LangPackage{
		{Ecosystem: "pypi", Name: "OpenSSL", Version: "2", Path: "/p", Count: 1},
		{Ecosystem: "npm", Name: "openssl", Version: "1", Path: "/n", Count: 1},
		{Ecosystem: "npm", Name: "lodash", Version: "4", Path: "/l", Count: 1},
	}}
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "b", ZabbixID: "2", TenantID: "t2", Lang: lang, Packages: []inventory.Package{
			{Name: "OpenSSL", Version: "3", Arch: "amd64"},
			{Name: "libssl3", Version: "3", Arch: "amd64", SourceName: "openssl"},
			{Name: "curl", Version: "8", Arch: "amd64"}}},
		{Name: "a", ZabbixID: "1", TenantID: "t1", Lang: lang, Packages: []inventory.Package{{Name: "openssl", Version: "3", Arch: "amd64"}}},
		{Name: "c", ZabbixID: "3", TenantID: "t1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// a list that became unknown is not read
	if _, err := s.db.ExecContext(ctx, `INSERT INTO lang_packages(host,ecosystem,name,version,path,count) VALUES ('c','npm','openssl','1','/x',1)`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sc       Scope
		os, lang string
	}{
		{AllScope, "a/openssl b/OpenSSL b/libssl3", "a/npm/openssl a/pypi/OpenSSL b/npm/openssl b/pypi/OpenSSL"},
		{TenantScope("t1"), "a/openssl", "a/npm/openssl a/pypi/OpenSSL"},
		{TenantScope("none"), "", ""},
	} {
		pk, err := s.InstalledPackagesScoped(ctx, c.sc, "OPENSSL", "nosuch")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range pk {
			got = append(got, p.Host+"/"+p.Name)
		}
		if strings.Join(got, " ") != c.os {
			t.Errorf("os %s: %v", c.sc.json(), got)
		}
		lp, err := s.InstalledLangPackagesScoped(ctx, c.sc, "OPENSSL", "nosuch")
		if err != nil {
			t.Fatal(err)
		}
		got = nil
		for _, p := range lp {
			got = append(got, p.Host+"/"+p.Ecosystem+"/"+p.Name)
		}
		if strings.Join(got, " ") != c.lang {
			t.Errorf("lang %s: %v", c.sc.json(), got)
		}
	}
}

// The lookups by name go through the name indexes: they never read every
// package row, neither for all hosts nor for a tenant.
func TestInstalledByNameQueryPlans(t *testing.T) {
	t.Parallel()
	s := open(t)
	bigHost(t, s, 500)
	ctx := context.Background()
	s.Optimize(ctx)
	for _, sc := range []Scope{AllScope, TenantScope("t1")} {
		for _, c := range []struct {
			query   string
			args    []any
			indexes []string
		}{
			{installedPackagesSQL, []any{`["pkg1"]`, sc.json()}, []string{"packages_by_lower_name", "packages_by_lower_source"}},
			{installedLangPackagesSQL, []any{`["pkg1"]`, sc.json(), StateOK}, []string{"lang_packages_by_lower_name"}},
		} {
			plan, err := queryAll(ctx, s.db, "EXPLAIN QUERY PLAN "+c.query, scanPlanDetail, c.args...)
			if err != nil {
				t.Fatal(err)
			}
			all := strings.Join(plan, "\n")
			for _, ix := range c.indexes {
				if !strings.Contains(all, ix) {
					t.Errorf("%s: %s not used:\n%s", sc.json(), ix, all)
				}
			}
			if slices.ContainsFunc(plan, func(d string) bool {
				return slices.ContainsFunc([]string{"packages", "p", "lang_packages", "l"}, func(tb string) bool {
					return d == "SCAN "+tb || strings.HasPrefix(d, "SCAN "+tb+" ")
				})
			}) {
				t.Errorf("%s: full scan:\n%s", sc.json(), all)
			}
		}
	}
}

func scanPlanDetail(r *sql.Rows, d *string) error {
	var id, parent, unused int
	return r.Scan(&id, &parent, &unused, d)
}
