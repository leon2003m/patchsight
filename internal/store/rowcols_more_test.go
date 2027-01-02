package store

import (
	"context"
	"reflect"
	"testing"
)

// TestOpenGroupsByPackageCopyEqualsTables: the open group counts of the packages page, from the copy,
// equal the grouped read of the tables, for scopes, search texts and name lists.
func TestOpenGroupsByPackageCopyEqualsTables(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	// a host finding that a current not-affected assessment covers is not an open group
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: "CVE-2026-0003", State: AssessNotAffected, Justification: "vulnerable_code_not_present", Note: "not reachable", ExpiryDays: 30}); err != nil {
		t.Fatalf("assess: %v", err)
	}
	names := [][]string{{"openssl"}, {"openssl", "libssl3", "bash", "legacy", "nothing"}, {"linux-image-6.1.0-10-amd64"}, {}}
	run := func(on bool) []map[string]int {
		var out []map[string]int
		withRowCols(on, func() {
			for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("none")} {
				for _, q := range []string{"ssl", "lib", "OPENSSL", "bash", "CVE-2026-000", "li", "zzz"} {
					for _, ns := range names {
						m, err := s.OpenGroupsByPackageScoped(ctx, sc, q, ns)
						if err != nil {
							t.Fatal(err)
						}
						out = append(out, m)
					}
				}
			}
		})
		return out
	}
	want := run(false)
	before := rowColsReads.Load()
	got := run(true)
	if rowColsReads.Load() == before {
		t.Fatal("the copy answered nothing")
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("the copy answers differently from the tables:\n tables %v\n copy   %v", want, got)
	}
	n := 0
	for _, m := range want {
		n += len(m)
	}
	if n == 0 {
		t.Fatal("the world has no open group: the test compares nothing")
	}
}

// TestFeedMemoFollowsFeedWrites: the memory of the feed values sees every write of the tables kev and epss,
// also a plain SQL write.
func TestFeedMemoFollowsFeedWrites(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	ids := []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-4242"}
	read := func() map[string]feedVal {
		m, err := s.feedVals(ctx, ids)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	first := read()
	if !first["CVE-2026-0001"].kev || first["CVE-2026-0002"].score != 0.9 || first["CVE-2026-4242"] != (feedVal{}) {
		t.Fatalf("first read: %+v", first)
	}
	if !reflect.DeepEqual(first, read()) {
		t.Fatal("a second read differs")
	}
	for _, step := range []struct{ sql, name string }{
		{`INSERT OR REPLACE INTO epss(cve,score,percentile) VALUES ('CVE-2026-4242',0.25,0.5)`, "insert"},
		{`UPDATE epss SET score=0.5 WHERE cve='CVE-2026-0002'`, "update"},
		{`DELETE FROM kev WHERE cve='CVE-2026-0001'`, "delete"},
	} {
		if _, err := s.db.ExecContext(ctx, step.sql); err != nil {
			t.Fatal(err)
		}
		got := read()
		h := s.rowColsHolder()
		h.mu.Lock()
		h.feed = nil // the same read without the memory
		h.mu.Unlock()
		if want := read(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: memory %+v, tables %+v", step.name, got, want)
		}
	}
	if got := read(); got["CVE-2026-4242"].score != 0.25 || got["CVE-2026-0001"].kev || got["CVE-2026-0002"].score != 0.5 {
		t.Fatalf("last read: %+v", got)
	}
}
