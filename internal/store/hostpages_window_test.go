package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// TestHostPagesOneEvaluationEqualsTwo: /hosts/{name}/vulns and /software with the total from the same
// evaluation of the CTE equal the old two-evaluation path for every sort key, direction, filter and
// offset (also past the end), for every scope, and after an assessment.
func TestHostPagesOneEvaluationEqualsTwo(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := perfWorld(t)
	ctx := context.Background()
	t.Cleanup(func() { useHostListWindow = true })
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")} {
			for _, host := range []string{"h00", "h03", "h09"} {
				vis, _ := s.hostVisible(ctx, sc, host)
				for _, key := range []string{"", HostFindSortID, HostFindSortSeverity, HostFindSortPriority, HostFindSortSource, HostFindSortPackage, HostFindSortInstall, HostFindSortFixed, HostFindSortStatus, HostFindSortFirst} {
					for _, desc := range []bool{false, true} {
						for _, f := range []HostFindFilter{{}, {Status: HostStatusAll}, {Severity: "HIGH"}, {Fix: FixNone}, {Query: "CVE-2026-000"}, {Status: HostStatusAssessed}, {Source: SrcContainer}} {
							f.Sort, f.Desc = key, desc
							for _, pg := range [][2]int{{0, 5}, {5, 5}, {0, 1000}, {100000, 5}} {
								useHostListWindow = false
								want, werr := s.HostFindingsPageScoped(ctx, sc, host, f, pg[0], pg[1])
								useHostListWindow = true
								got, gerr := s.HostFindingsPageScoped(ctx, sc, host, f, pg[0], pg[1])
								if (werr == nil) != (gerr == nil) || (!vis) != (gerr != nil) {
									t.Fatalf("%s: errors %v / %v (visible %v)", label, werr, gerr, vis)
								}
								if len(want.Rows) == 0 {
									want.Rows = nil
								}
								if len(got.Rows) == 0 {
									got.Rows = nil
								}
								if !reflect.DeepEqual(got, want) {
									t.Fatalf("%s: findings %v %s sort %q desc %v filter %+v page %v:\n got %+v\nwant %+v", label, sc.json(), host, key, desc, f, pg, got, want)
								}
							}
						}
					}
				}
			}
		}
	}
	check("fresh")
	var host, vuln string
	if err := s.db.QueryRow(`SELECT host, vuln_id FROM finding_groups WHERE host='h03' ORDER BY vuln_id LIMIT 1`).Scan(&host, &vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", notAffected(host, vuln)); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
}

// The software tab of the same comparison, a test of its own so that CI can put it in another shard.
func TestHostSoftwarePagesOneEvaluationEqualsTwo(t *testing.T) {
	s := perfWorld(t)
	ctx := context.Background()
	t.Cleanup(func() { useHostListWindow = true })
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")} {
			for _, host := range []string{"h00", "h03", "h09"} {
				for _, key := range []string{"", SoftSortName, SoftSortVersion, SoftSortOrigin, SoftSortUpdate, SoftSortCVEs, SoftSortPath, SoftSortChanged} {
					for _, desc := range []bool{false, true} {
						for _, origin := range []string{OriginAll, OriginUpgradable, OriginOutside, OriginUnmanaged, OriginLanguage} {
							f := HostSoftwareFilter{Sort: key, Desc: desc, Origin: origin}
							for _, pg := range [][2]int{{0, 3}, {3, 3}, {0, 1000}, {100000, 3}} {
								useHostListWindow = false
								want, werr := s.HostSoftwarePageScoped(ctx, sc, host, f, pg[0], pg[1])
								useHostListWindow = true
								got, gerr := s.HostSoftwarePageScoped(ctx, sc, host, f, pg[0], pg[1])
								if (werr == nil) != (gerr == nil) {
									t.Fatalf("%s: software errors %v / %v", label, werr, gerr)
								}
								if len(want.Rows) == 0 {
									want.Rows = nil
								}
								if len(got.Rows) == 0 {
									got.Rows = nil
								}
								if !reflect.DeepEqual(got, want) {
									t.Fatalf("%s: software %v %s sort %q desc %v origin %q page %v:\n got %+v\nwant %+v", label, sc.json(), host, key, desc, origin, pg, fmt.Sprint(got), fmt.Sprint(want))
								}
							}
						}
					}
				}
			}
		}
	}
	check("fresh")
	var host, vuln string
	if err := s.db.QueryRow(`SELECT host, vuln_id FROM finding_groups WHERE host='h03' ORDER BY vuln_id LIMIT 1`).Scan(&host, &vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", notAffected(host, vuln)); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
}
