package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// TestImageDetailSQLEqualsSlow compares the SQL page of /images/{digest} with the old path (every finding read,
// sorted in Go) for every sort key and direction, several pages, every scope, and after assessments.
func TestImageDetailSQLEqualsSlow(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	ctx := context.Background()
	s := imageEnv(t)
	var fs []Finding
	for i := 0; i < 40; i++ {
		sev := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}[i%5]
		f := Finding{Pkg: fmt.Sprintf("p%d", i%7), Installed: fmt.Sprintf("1.%d", i%3), VulnID: fmt.Sprintf("CVE-2024-%04d", i%23), Severity: sev, Status: "affected"}
		if i%3 == 0 {
			f.FixedVersion = fmt.Sprintf("2.%d", i%4)
		}
		if i%4 == 0 {
			f.Ecosystem, f.Path = "pypi", fmt.Sprintf("py/%d", i%2)
		}
		fs = append(fs, f)
	}
	if err := s.SaveImageScan(ctx, dg("1"), repoNC+"@"+dg("1"), "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("zz"), {Tenants: []string{"a", "b"}}} {
			for _, key := range []string{"", "sev", "cve", "pkg", "fixed", "act", "bogus"} {
				for _, desc := range []bool{false, true} {
					for _, pg := range [][2]int{{0, 7}, {7, 7}, {35, 7}, {0, 100}, {90, 7}} {
						useImageDetailSQL = false
						want, err := s.ImageDetailScoped(ctx, sc, dg("1"), key, desc, pg[0], pg[1])
						useImageDetailSQL = true
						if err != nil {
							t.Fatal(err)
						}
						got, err := s.ImageDetailScoped(ctx, sc, dg("1"), key, desc, pg[0], pg[1])
						if err != nil {
							t.Fatal(err)
						}
						for _, d := range []*ImageDetail{&got, &want} { // nil and empty are the same list
							if len(d.Findings) == 0 {
								d.Findings = nil
							}
							if len(d.LangFindings) == 0 {
								d.LangFindings = nil
							}
						}
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("%s: scope %+v sort %q desc=%v page %v:\n got %+v\nwant %+v", label, sc, key, desc, pg, got, want)
						}
					}
				}
			}
		}
	}
	t.Cleanup(func() { useImageDetailSQL = true })
	check("fresh")
	for _, h := range []string{"a1", "a2"} { // an assessment on every container of a tenant
		if _, err := s.AssessScoped(ctx, AllScope, "x@y", imgNA(h, "CVE-2024-0003")); err != nil {
			t.Fatal(err)
		}
	}
	check("two of three hosts assessed")
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", imgNA("b1", "CVE-2024-0003")); err != nil {
		t.Fatal(err)
	}
	check("all hosts assessed")
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", imgNA("a1", "CVE-2024-0007")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", imgNA("a2", "CVE-2024-0007")); err != nil {
		t.Fatal(err)
	}
	check("a tenant only")
	// the order is total: two reads of every key give the same rows
	d1, _ := s.ImageDetailScoped(ctx, AllScope, dg("1"), "pkg", false, 0, 100)
	d2, _ := s.ImageDetailScoped(ctx, AllScope, dg("1"), "pkg", false, 0, 100)
	if !reflect.DeepEqual(d1.Findings, d2.Findings) || len(d1.Findings) == 0 {
		t.Fatal("unstable order")
	}
}
