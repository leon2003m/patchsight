package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const repoNC = "reg/nextcloud"

func ncCtr(name, digest string) inventory.Container {
	return inventory.Container{Name: name, ImageRef: "nextcloud:29", ImageDigest: digest, State: "running", ScanRef: repoNC + "@" + digest}
}

// imageEnv: tenant a has a1 (package CVE-1, nextcloud container with image CVE-9
// and CVE-8) and a2 (the same digest); tenant b has b1 (the same digest and the
// package CVE-1); n1 has no tenant and a package CVE-1.
func imageEnv(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s := open(t)
	ctrs := []inventory.Container{ncCtr("nc", dg("1"))}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", ContainersKnown: true, Containers: ctrs},
		{Name: "a2", ZabbixID: "2", TenantID: "a", ContainersKnown: true, Containers: ctrs},
		{Name: "b1", ZabbixID: "3", TenantID: "b", ContainersKnown: true, Containers: ctrs},
		{Name: "n1", ZabbixID: "4"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a1", "a2", "b1", "n1"} {
		if err := s.SaveScan(ctx, h, "h", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
			t.Fatal(err)
		}
	}
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8")
	return s
}

func saveNC(t *testing.T, s *Store, digest string, cves ...string) {
	t.Helper()
	var fs []Finding
	for _, c := range cves {
		fs = append(fs, Finding{Pkg: "libx", Installed: "1", VulnID: c, Severity: "CRITICAL", Status: "affected"})
	}
	if err := s.SaveImageScan(context.Background(), digest, repoNC+"@"+digest, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
}

func imgNA(host, cve string) AssessInput {
	in := notAffected(host, cve)
	in.Image = repoNC
	return in
}

func ctrOpen(t *testing.T, s *Store, host string) (open, assessed int) {
	t.Helper()
	d, err := s.containerViews(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d {
		open += c.Total
		assessed += c.AssessedTotal
	}
	return
}

func TestImageRepoOfScanRef(t *testing.T) {
	t.Parallel()
	d := "@" + dg("1")
	for in, want := range map[string]string{
		"reg/nextcloud" + d: "reg/nextcloud", "reg:5000/a/b" + d: "reg:5000/a/b", "docker.io/library/nginx" + d: "docker.io/library/nginx",
		"": "", "reg/x": "", "reg/x:1": "", "@" + dg("1"): "", "reg/x:1" + d: "", "reg/x@md5:abc": "", "REG/x" + d: "",
		"reg/x y" + d: "", "reg/x@": "",
	} {
		if got := ImageRepoOfScanRef(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestImageAssessmentLowersOnlyThatHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if o, a := ctrOpen(t, s, "a1"); o != 2 || a != 0 {
		t.Fatalf("before: %d %d", o, a)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a1", "CVE-9")); err != nil {
		t.Fatal(err)
	}
	if o, a := ctrOpen(t, s, "a1"); o != 1 || a != 1 {
		t.Errorf("a1 after: open %d assessed %d", o, a)
	}
	for _, h := range []string{"a2", "b1"} { // same digest, other hosts: unchanged
		if o, a := ctrOpen(t, s, h); o != 2 || a != 0 {
			t.Errorf("%s must stay open: %d %d", h, o, a)
		}
	}
	// The package findings of a1 are untouched: image assessments are a separate key.
	if o, a := openCount(t, s, AllScope, "a1"); o != 1 || a != 0 {
		t.Errorf("package findings: %d %d", o, a)
	}
	// /vulns
	l, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "a1"}, Location: LocContainer}, 100)
	if err != nil || l.Total != 1 || len(l.Assessed) != 1 || l.Assessed[0].VulnID != "CVE-9" || l.Assessed[0].Image != repoNC || l.Assessed[0].Assessment == nil {
		t.Fatalf("combined a1: %+v %v", l, err)
	}
	if l.Counts[TierNow].Container+l.Counts[TierSoon].Container != 1 {
		t.Errorf("tier counts include the assessed finding: %+v", l.Counts)
	}
	if l, _ = s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "a2"}, Location: LocContainer}, 100); l.Total != 2 || len(l.Assessed) != 0 {
		t.Errorf("combined a2: %d %d", l.Total, len(l.Assessed))
	}
	// status API counts: the finding moves to not_affected, in the same unit
	st, _ := s.HostStatus(ctx)
	for _, h := range st {
		switch h.Name {
		case "a1":
			if h.Findings.Critical != 1 || h.Findings.High != 1 || h.NotAffected != 1 {
				t.Errorf("a1 status: %+v na=%d", h.Findings, h.NotAffected)
			}
		case "a2":
			if h.Findings.Critical != 2 || h.NotAffected != 0 {
				t.Errorf("a2 status: %+v na=%d", h.Findings, h.NotAffected)
			}
		}
	}
	// /containers: a ref running on a1 and a2 keeps the finding open (a2 has no assessment)
	inv, err := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{})
	if err != nil || inv.Images[0].Refs[0].Total != 2 || inv.Images[0].Refs[0].Assessed != 0 {
		t.Fatalf("inventory with one of two hosts assessed: %+v %v", inv.Images, err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a2", "CVE-9")); err != nil {
		t.Fatal(err)
	}
	inv, _ = s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{})
	if r := inv.Images[0].Refs[0]; r.Total != 1 || r.Assessed != 1 || r.Severities.Critical != 1 {
		t.Errorf("inventory with both hosts assessed: %+v", r)
	}
	// tenant a's view of the same digest does not include b1's container and counts
	// b1 as open in the global view
	inv, _ = s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{})
	if r := inv.Images[0].Refs[0]; r.Total != 2 || r.Assessed != 0 {
		t.Errorf("global inventory (b1 has no assessment): %+v", r)
	}
	// the host's assessed list carries who/when/why
	d, _ := s.containerViews(ctx, "a1")
	if len(d[0].Assessed) != 1 || d[0].Assessed[0].Assessment == nil || d[0].Assessed[0].Assessment.Actor != "admin@x" {
		t.Errorf("assessed list: %+v", d[0].Assessed)
	}
}

func TestImageAssessmentSurvivesDigestChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a1", "CVE-9")); err != nil {
		t.Fatal(err)
	}
	// image update: a new digest, same repository, the CVE is still in it
	nd := dg("2")
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{ncCtr("nc", nd)}},
		{Name: "a2", ZabbixID: "2", TenantID: "a"}, {Name: "b1", ZabbixID: "3", TenantID: "b"}, {Name: "n1", ZabbixID: "4"},
	}); err != nil {
		t.Fatal(err)
	}
	saveNC(t, s, nd, "CVE-9", "CVE-7")
	if o, a := ctrOpen(t, s, "a1"); o != 1 || a != 1 {
		t.Errorf("assessment must survive the digest change: open %d assessed %d", o, a)
	}
	// the CVE is fixed in the new build: it is no longer a current finding, so it
	// cannot be assessed again, and the old assessment lowers nothing
	nd2 := dg("3")
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{ncCtr("nc", nd2)}},
	}); err != nil {
		t.Fatal(err)
	}
	saveNC(t, s, nd2, "CVE-7")
	if o, a := ctrOpen(t, s, "a1"); o != 1 || a != 0 {
		t.Errorf("fixed CVE: open %d assessed %d", o, a)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a1", "CVE-9")); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("assess of a CVE that is gone: %v", err)
	}
	// it comes back in a later build: the earlier assessment applies again while unexpired
	nd3 := dg("4")
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{ncCtr("nc", nd3)}},
	}); err != nil {
		t.Fatal(err)
	}
	saveNC(t, s, nd3, "CVE-9")
	if _, a := ctrOpen(t, s, "a1"); a != 1 {
		t.Errorf("returning CVE: assessed %d", a)
	}
}

func TestImageAssessmentNeverLowersAmbiguousFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a1", "CVE-9")); err != nil {
		t.Fatal(err)
	}
	// An image assessment is invalid for a repository that does not run on the
	// host, and a bad repository is rejected, never matched.
	for _, img := range []string{"other/repo", "reg/nextcloud:29", "reg/nextcloud@" + dg("1"), "Reg/NextCloud", "reg/ x"} {
		in := imgNA("a1", "CVE-9")
		in.Image = img
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err == nil {
			t.Errorf("image %q accepted", img)
		}
	}
	// A container whose scan_ref cannot be parsed keeps its findings open even if
	// an assessment row with an empty or matching text exists.
	if _, err := s.db.Exec(`UPDATE containers SET scan_ref='garbage' WHERE host='a1'`); err != nil {
		t.Fatal(err)
	}
	if o, a := ctrOpen(t, s, "a1"); a != 0 || o != 2 {
		t.Errorf("unparseable scan_ref: open %d assessed %d", o, a)
	}
	// an assessment with image='' (a package assessment) of the same CVE never
	// lowers an image finding either
	if _, err := s.db.Exec(`UPDATE containers SET scan_ref='reg/nextcloud@` + dg("1") + `' WHERE host='a1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE assessments SET image=''`); err != nil {
		t.Fatal(err)
	}
	if o, a := ctrOpen(t, s, "a1"); a != 0 || o != 2 {
		t.Errorf("package assessment lowered an image finding: open %d assessed %d", o, a)
	}
}

func TestImageAssessmentExpiryAndFactReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	in := imgNA("a1", "CVE-9")
	in.ExpiryDays = 10
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10*24*time.Hour - time.Second)
	if _, a := ctrOpen(t, s, "a1"); a != 1 {
		t.Fatalf("before expiry: %d", a)
	}
	now = now.Add(time.Second)
	if o, a := ctrOpen(t, s, "a1"); a != 0 || o != 2 {
		t.Fatalf("expired assessment must reopen the finding: open %d assessed %d", o, a)
	}
	d, _ := s.containerViews(ctx, "a1")
	if f := d[0].Findings; len(f) != 2 || f[1].VulnID != "CVE-9" || f[1].Assessment == nil || !f[1].Assessment.Expired {
		t.Errorf("expired mark: %+v", f)
	}
	st, _ := s.HostStatus(ctx)
	for _, h := range st {
		if h.Name == "a1" && (h.NotAffected != 0 || h.Findings.Critical != 2) {
			t.Errorf("status after expiry: %+v %d", h.Findings, h.NotAffected)
		}
	}

	// facts: the image assessment relies on a fact; changing it reopens it
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "nc.public", "false", 30); err != nil {
		t.Fatal(err)
	}
	f := imgNA("a1", "CVE-9")
	f.ReliesOn = []string{"nc.public"}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", f); err != nil {
		t.Fatal(err)
	}
	if _, a := ctrOpen(t, s, "a1"); a != 1 {
		t.Fatal("not assessed")
	}
	if ch, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "nc.public", "true", 30); err != nil || !ch {
		t.Fatalf("fact change: %v %v", ch, err)
	}
	if o, a := ctrOpen(t, s, "a1"); a != 0 || o != 2 {
		t.Errorf("fact change must reopen the image assessment: open %d assessed %d", o, a)
	}
	v, ok, err := s.AssessmentViewImageScoped(ctx, AllScope, "a1", repoNC, "CVE-9")
	if err != nil || !ok || v.Current == nil || v.Current.State != AssessInvestigating || v.Current.Source != SourceSystem ||
		v.Current.Image != repoNC || !strings.Contains(v.Current.Reason, "nc.public") {
		t.Fatalf("reopen row: %+v %v %v", v.Current, ok, err)
	}
	evs, _ := s.AssessmentEventsAfter(ctx, 0, 100)
	last := evs[len(evs)-1]
	if last.Kind != "reopened" || last.Image != repoNC || last.Host != "a1" {
		t.Errorf("reopen event: %+v", last)
	}
	// revoke and expiry reopen too
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "nc.other", "x", 5); err != nil {
		t.Fatal(err)
	}
	f.ReliesOn = []string{"nc.other"}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", f); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * 24 * time.Hour)
	if n, err := s.SweepAssessments(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if v, _, _ := s.AssessmentViewImageScoped(ctx, AllScope, "a1", repoNC, "CVE-9"); v.Current.State != AssessInvestigating || !strings.Contains(v.Current.Reason, "expired") {
		t.Errorf("fact expiry: %+v", v.Current)
	}
}

func TestImageAssessmentAndPackageAreSeparateKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	// a1 has CVE-1 as a package finding; give the image the same CVE
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8", "CVE-1")
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if o, a := ctrOpen(t, s, "a1"); a != 0 || o != 3 {
		t.Errorf("package assessment must not lower the image finding: %d %d", o, a)
	}
	aff := AssessInput{Host: "a1", VulnID: "CVE-1", State: AssessAffected, Image: repoNC}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", aff); err != nil {
		t.Fatal(err)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 0 || a != 1 {
		t.Errorf("an image assessment must not change the package assessment: %d %d", o, a)
	}
	if c := current(t, s, "a1", "CVE-1"); c.State != AssessNotAffected || c.Image != "" {
		t.Errorf("package current: %+v", c)
	}
	// the AI hint's "human assessment" lookup sees only package assessments
	if _, err := s.SuggestionsScoped(ctx, AllScope, "a1"); err != nil {
		t.Fatal(err)
	}
}

func TestAssessScopedImageWritesAreScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if _, err := s.AssessScoped(ctx, TenantScope("a"), "admin@x", imgNA("b1", "CVE-9")); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("tenant b host: %v", err)
	}
	if _, err := s.AssessScoped(ctx, TenantScope("a"), "admin@x", imgNA("n1", "CVE-9")); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("unassigned host: %v", err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("n1", "CVE-9")); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("host without containers: %v", err)
	}
	if n := tableRows(t, s, "assessments"); n != 0 {
		t.Errorf("%d rows written by refused saves", n)
	}
	if _, ok, _ := s.AssessmentViewImageScoped(ctx, TenantScope("a"), "b1", repoNC, "CVE-9"); ok {
		t.Error("tenant a sees tenant b's image view")
	}
	if _, ok, _ := s.AssessmentViewImageScoped(ctx, TenantScope("a"), "a1", repoNC, "CVE-9"); !ok {
		t.Error("own image view missing")
	}
}

func bulkIn(state string) AssessInput {
	return AssessInput{VulnID: "CVE-9", State: state, Justification: "component_not_present", Note: "no public repos"}
}

func TestAssessBulkAllOrNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	good := []AssessTarget{{"a1", repoNC}, {"a2", repoNC}}
	// every kind of bad target fails the whole request and writes nothing
	for name, bad := range map[string]AssessTarget{
		"other tenant":     {"b1", repoNC},
		"unassigned host":  {"n1", ""},
		"no such host":     {"zz", repoNC},
		"cve not on image": {"a1", "other/repo"},
		"cve not on pkgs":  {"a1", ""}, // CVE-9 is only an image finding
		"bad repo":         {"a1", "reg/x:tag"},
	} {
		a, err := s.AssessBulkScoped(ctx, TenantScope("a"), "admin@x", bulkIn(AssessNotAffected), append(append([]AssessTarget{}, good...), bad))
		if err == nil || a != nil {
			t.Errorf("%s: accepted", name)
		}
		if n := tableRows(t, s, "assessments"); n != 0 {
			t.Fatalf("%s: %d assessment rows written", name, n)
		}
		if n := tableRows(t, s, "assessment_events"); n != 0 {
			t.Fatalf("%s: %d events written", name, n)
		}
	}
	// invalid common input
	in := bulkIn(AssessNotAffected)
	in.Note = ""
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", in, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("no note: %v", err)
	}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", bulkIn(AssessNotAffected), nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("no targets: %v", err)
	}
	// a bad fact fails the whole request after the first host's fact was set
	in = bulkIn(AssessNotAffected)
	in.ReliesOn = []string{"missing"}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", in, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("missing fact: %v", err)
	}
	if n := tableRows(t, s, "host_facts"); n != 0 {
		t.Errorf("%d facts written by a failed request", n)
	}
	// the good request writes everything, one batch
	as, err := s.AssessBulkScoped(ctx, TenantScope("a"), "admin@x", bulkIn(AssessNotAffected), append(good, good[0])) // a duplicate counts once
	if err != nil || len(as) != 2 {
		t.Fatalf("bulk: %v %v", as, err)
	}
	for _, h := range []string{"a1", "a2"} {
		if _, a := ctrOpen(t, s, h); a != 1 {
			t.Errorf("%s not assessed", h)
		}
	}
	if _, a := ctrOpen(t, s, "b1"); a != 0 {
		t.Error("b1 assessed")
	}
	evs, _ := s.AssessmentEventsAfter(ctx, 0, 100)
	if len(evs) != 2 || evs[0].Batch == "" || evs[0].Batch != evs[1].Batch || evs[0].Image != repoNC {
		t.Errorf("events: %+v", evs)
	}
	// a single save has no batch
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("n1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if evs, _ = s.AssessmentEventsAfter(ctx, evs[1].EventID, 10); len(evs) != 1 || evs[0].Batch != "" {
		t.Errorf("single event: %+v", evs)
	}
}

func TestAssessBulkMixedTargetsFactsAndCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8", "CVE-1") // CVE-1 is a package finding AND an image finding on a1
	in := AssessInput{VulnID: "CVE-1", State: AssessNotAffected, Justification: "component_not_present", Note: "n",
		NewFacts: []FactInput{{"gitlab.public_repos", "false"}}}
	as, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", in, []AssessTarget{{"a1", ""}, {"a1", repoNC}, {"n1", ""}})
	if err != nil || len(as) != 3 {
		t.Fatalf("%v %v", as, err)
	}
	for _, h := range []string{"a1", "n1"} {
		fs, _ := s.HostFactsScoped(ctx, AllScope, h)
		if len(fs) != 1 || fs[0].Key != "gitlab.public_repos" {
			t.Errorf("%s facts: %+v", h, fs)
		}
	}
	// the new facts are relied on by every target and no sibling was reopened
	if c := current(t, s, "a1", "CVE-1"); c.State != AssessNotAffected || len(c.Facts) != 1 {
		t.Errorf("package target: %+v", c)
	}
	if v, _, _ := s.AssessmentViewImageScoped(ctx, AllScope, "a1", repoNC, "CVE-1"); v.Current == nil || v.Current.State != AssessNotAffected {
		t.Errorf("image target: %+v", v.Current)
	}
	// changing the fact value in a later bulk save reopens other CVEs relying on it, in the same batch
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a1", "CVE-8")); err != nil {
		t.Fatal(err)
	}
	rel := imgNA("a1", "CVE-9")
	rel.ReliesOn = []string{"gitlab.public_repos"}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", rel); err != nil {
		t.Fatal(err)
	}
	in2 := AssessInput{VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{"gitlab.public_repos", "true"}}}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", in2, []AssessTarget{{"a1", ""}, {"n1", ""}}); err != nil {
		t.Fatal(err)
	}
	evs, _ := s.AssessmentEventsAfter(ctx, 0, 1000)
	var reopened int
	var batch string
	for _, e := range evs {
		if e.Kind == "reopened" && e.VulnID == "CVE-9" {
			reopened++
			batch = e.Batch
		}
	}
	if reopened != 1 || batch == "" {
		t.Errorf("reopen inside a bulk save: %d batch %q", reopened, batch)
	}
	// cap
	var many []AssessTarget
	for i := 0; i <= MaxBulkTargets; i++ {
		many = append(many, AssessTarget{fmt.Sprintf("h%d", i), ""})
	}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", AssessInput{VulnID: "CVE-9", State: AssessAffected}, many); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "200") {
		t.Errorf("cap: %v", err)
	}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", AssessInput{VulnID: "CVE-9", State: AssessAffected}, many[:MaxBulkTargets]); errors.Is(err, ErrInvalid) {
		t.Errorf("exactly the cap must pass validation: %v", err) // then fails as not found, not as invalid
	}
}

func TestAssessmentEventsAfterNeverCutsABatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("n1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	in := AssessInput{VulnID: "CVE-9", State: AssessAffected}
	if _, err := s.AssessBulkScoped(ctx, AllScope, "admin@x", in, []AssessTarget{{"a1", repoNC}, {"a2", repoNC}, {"b1", repoNC}}); err != nil {
		t.Fatal(err)
	}
	evs, _ := s.AssessmentEventsAfter(ctx, 0, 2) // limit 2 ends inside the batch
	if len(evs) != 4 {
		t.Errorf("batch was cut: %d events", len(evs))
	}
}

func TestBulkViewScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8", "CVE-1")
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "k.one", "v", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "b1", "k.secret", "v", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("b1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	v, err := s.BulkViewScoped(ctx, TenantScope("a"), "CVE-1")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, t := range v.Targets {
		got = append(got, t.Host+"|"+t.Image)
	}
	if strings.Join(got, ",") != "a1|,a1|"+repoNC+",a2|,a2|"+repoNC {
		t.Errorf("targets: %v", got)
	}
	if v.Targets[0].Current == nil || v.Targets[0].Current.State != AssessNotAffected || v.Targets[1].Current != nil {
		t.Errorf("current assessments: %+v %+v", v.Targets[0].Current, v.Targets[1].Current)
	}
	if strings.Join(v.FactKeys, ",") != "k.one" {
		t.Errorf("fact keys leak or missing: %v", v.FactKeys)
	}
	all, _ := s.BulkViewScoped(ctx, AllScope, "CVE-1")
	if len(all.Targets) != 7 { // a1, a2, b1: pkg+img, n1 pkg
		t.Errorf("global targets: %d", len(all.Targets))
	}
	if e, _ := s.BulkViewScoped(ctx, Scope{}, "CVE-1"); len(e.Targets) != 0 {
		t.Error("empty scope sees targets")
	}
	if e, _ := s.BulkViewScoped(ctx, AllScope, "CVE-NONE"); len(e.Targets) != 0 {
		t.Error("unknown CVE has targets")
	}
}

// The migration keeps old assessments and events as package-scope rows.
func TestAssessImageMigrationKeepsOldRows(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0031_asset_feeds.sql")
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`INSERT INTO assessments(host,vuln_id,state,justification,note,actor,created_at,expires_at,facts,source,reason)
 VALUES ('h1','CVE-1','not_affected','component_not_present','n','a','2026-11-01T00:00:00Z','2999-01-01T00:00:00Z','[]','human','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO assessment_events(ts,kind,host,vuln_id,state,justification,actor,note,reason) VALUES ('t','assessed','h1','CVE-1','not_affected','','a','n','')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0031: %v", err)
	}
	defer s.Close()
	var img, evImg, evBatch string
	if err := s.db.QueryRow(`SELECT image FROM assessments`).Scan(&img); err != nil || img != "" {
		t.Errorf("old assessment image: %q %v", img, err)
	}
	if err := s.db.QueryRow(`SELECT image, batch FROM assessment_events`).Scan(&evImg, &evBatch); err != nil || evImg != "" || evBatch != "" {
		t.Errorf("old event: %q %q %v", evImg, evBatch, err)
	}
	// the old row is the current package assessment of (h1, CVE-1)
	cur, err := s.currentAssessments(context.Background(), AllScope)
	if err != nil || cur[[2]string{"h1", "CVE-1"}] == nil || !cur[[2]string{"h1", "CVE-1"}].Active {
		t.Errorf("old assessment is not current: %v %v", cur, err)
	}
	evs, err := s.AssessmentEventsAfter(context.Background(), 0, 10)
	if err != nil || len(evs) != 1 || evs[0].Image != "" || evs[0].Batch != "" {
		t.Errorf("events: %+v %v", evs, err)
	}
}
