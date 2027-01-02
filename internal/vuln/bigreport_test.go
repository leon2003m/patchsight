package vuln

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// bigTrivy is a fake trivy that writes n valid vulnerability entries with a
// description of descKB kilobytes (like the real one, which repeats
// description and references per finding) and exits.
func bigTrivy(t *testing.T, n, descKB int) string {
	return fakeTrivy(t, fmt.Sprintf(`exec awk 'BEGIN {
  d = sprintf("%%%ds", ""); gsub(/ /, "x", d)
  printf "{\"Metadata\":{\"OS\":{\"Family\":\"debian\",\"Name\":\"12.9\"}},\"Results\":[{\"Target\":\"t\",\"Vulnerabilities\":["
  for (i = 1; i <= %d; i++) printf "%%s{\"VulnerabilityID\":\"CVE-2024-%%d\",\"PkgName\":\"linux-image\",\"InstalledVersion\":\"6.1.0\",\"Status\":\"affected\",\"Severity\":\"LOW\",\"Description\":\"%%s\"}", (i > 1 ? "," : ""), i, d
  printf "]}]}\n"
}'`, descKB*1024, n))
}

func TestScanOutputAboveOldCap(t *testing.T) {
	// 6000 findings of ~6 KB: 36 MB, above the old 32 MiB cap that failed real hosts.
	tr := &Trivy{Binary: bigTrivy(t, 6000, 6), CacheDir: "/c", Timeout: 60 * time.Second}
	rep, err := tr.Scan(context.Background(), []byte("{}"))
	if err != nil || len(rep.Findings) != 6000 || rep.Capped || rep.OSFamily != "debian" || rep.Sections != 1 {
		t.Fatalf("err=%v findings=%d capped=%v", err, len(rep.Findings), rep.Capped)
	}
}

func TestScanRunawayOutputStopsAtGuard(t *testing.T) {
	// Valid JSON that never ends: only the guard stops it, with a clear error.
	tr := &Trivy{CacheDir: "/c", Timeout: 30 * time.Second, maxOut: 1 << 20,
		Binary: fakeTrivy(t, `printf '{"Results":[{"Vulnerabilities":['; while :; do printf '{"VulnerabilityID":"CVE-1","PkgName":"a","InstalledVersion":"1","Status":"affected","Severity":"LOW"},'; done`)}
	start := time.Now()
	_, err := tr.Scan(context.Background(), []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "exceeds the guard") || time.Since(start) > 20*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestScanFailureModesAreDistinct(t *testing.T) {
	ctx := context.Background()
	run := func(timeout time.Duration, body string) string {
		tr := &Trivy{Binary: fakeTrivy(t, body), CacheDir: "/c", Timeout: timeout, maxOut: 1 << 20}
		_, err := tr.Scan(ctx, []byte("{}"))
		if err == nil {
			t.Fatalf("%q: no error", body)
		}
		return err.Error()
	}
	killed := run(10*time.Second, `kill -KILL $$`)
	timeout := run(300*time.Millisecond, `exec sleep 30`)
	guard := run(10*time.Second, `printf '{"Results":['; exec yes '{"a":1},'`)
	exit := run(10*time.Second, `echo "FATAL boom" >&2; exit 1`)
	bad := run(10*time.Second, `echo 'not json'`)
	if !strings.Contains(killed, "killed") || !strings.Contains(killed, "out of memory") || strings.Contains(killed, "timed out") {
		t.Errorf("killed: %s", killed)
	}
	if !strings.Contains(timeout, "timed out") || strings.Contains(timeout, "killed") {
		t.Errorf("timeout: %s", timeout)
	}
	if !strings.Contains(guard, "exceeds the guard") {
		t.Errorf("guard: %s", guard)
	}
	if !strings.Contains(exit, "FATAL boom") || strings.Contains(exit, "killed") {
		t.Errorf("exit: %s", exit)
	}
	if !strings.Contains(bad, "report json") || strings.Contains(bad, "killed") {
		t.Errorf("bad report: %s", bad)
	}
	all := []string{killed, timeout, guard, exit, bad}
	for i, a := range all {
		for _, b := range all[i+1:] {
			if a == b {
				t.Errorf("two failure modes share the message %q", a)
			}
		}
	}
}

func TestParseReportCapsFindings(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"Results":[{"Vulnerabilities":[`)
	for i := 0; i < MaxFindings+5; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"VulnerabilityID":"CVE-%d","PkgName":"a","InstalledVersion":"1","Status":"affected","Severity":"LOW"}`, i)
	}
	sb.WriteString(`]}]}`)
	rep, err := parseReport([]byte(sb.String()), rePkgName)
	if err != nil || len(rep.Findings) != MaxFindings || !rep.Capped {
		t.Fatalf("err=%v findings=%d capped=%v", err, len(rep.Findings), rep.Capped)
	}
}

func TestParseReportStreamStrict(t *testing.T) {
	for _, bad := range []string{`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":`, `{"Results":{}}`, `{"Results":[1]}`,
		`{"Results":[]} {"x":1}`, `{"Results":[{"Vulnerabilities":{}}]}`} {
		if _, err := parseReport([]byte(bad), rePkgName); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	rep, err := parseReport([]byte(`{"Other":{"a":[1,{"b":2}]},"Results":[{"Target":"x","Packages":[{"a":1}],"Vulnerabilities":null},{"Class":"os-pkgs"}]}`), rePkgName)
	if err != nil || rep.Sections != 2 || len(rep.Findings) != 0 {
		t.Errorf("%+v %v", rep, err)
	}
}

func TestBuildSBOMsBatches(t *testing.T) {
	os := inventory.OS{ID: "debian", Version: "12"}
	var base []inventory.Package
	for i := 0; i < 900; i++ {
		base = append(base, inventory.Package{Name: fmt.Sprintf("p%d", i), Version: "1", Arch: "amd64", SourceName: fmt.Sprintf("p%d", i), SourceVersion: "1"})
	}
	pkgs := kernelHost(base, 2) // 6 kernel packages
	lang := []inventory.LangPackage{{Ecosystem: inventory.EcoPyPI, Name: "requests", Version: "2.0", Path: "/x"}}
	sboms, err := BuildSBOMs(os, pkgs, lang)
	if err != nil {
		t.Fatal(err)
	}
	// 901 light components in 400+400+101, then one batch per kernel package.
	if len(sboms) != 3+6 {
		t.Fatalf("%d batches", len(sboms))
	}
	seen := map[string]int{}
	for i, b := range sboms {
		s := string(b)
		if !strings.Contains(s, `"type":"operating-system","name":"debian","version":"12"`) {
			t.Errorf("batch %d lacks the OS component", i)
		}
		if strings.Count(s, "linux-") > 0 && strings.Count(s, `"type":"library"`) != 1 {
			t.Errorf("kernel batch %d is not alone", i)
		}
		for _, p := range pkgs {
			if strings.Contains(s, `"name":"`+p.Name+`"`) {
				seen[p.Name]++
			}
		}
		if strings.Contains(s, "requests") {
			seen["requests"]++
		}
	}
	for _, p := range pkgs {
		if seen[p.Name] != 1 {
			t.Errorf("%s is in %d batches", p.Name, seen[p.Name])
		}
	}
	if seen["requests"] != 1 {
		t.Errorf("language package in %d batches", seen["requests"])
	}
	// A small host stays one SBOM, identical to BuildSBOM.
	small := pkgs[:5]
	one, _ := BuildSBOMs(os, small, nil)
	ref, _ := BuildSBOM(os, small, nil)
	if len(one) != 1 || string(one[0]) != string(ref) {
		t.Errorf("small host: %d batches", len(one))
	}
	if _, err := BuildSBOMs(inventory.OS{Pretty: "Alpine"}, small, nil); err == nil {
		t.Error("unsupported OS accepted")
	}
}

// batchEngine answers every batch with its own findings.
type batchEngine struct {
	fakeEngine
	perBatch int
	sev      string
	failAt   int
}

func (b *batchEngine) Scan(_ context.Context, _ []byte) (Report, error) {
	b.n++
	if b.failAt == b.n {
		return Report{}, fmt.Errorf("trivy was killed (out of memory?)")
	}
	r := Report{OSFamily: "debian", OSName: "12", Sections: 1}
	for i := 0; i < b.perBatch; i++ {
		r.Findings = append(r.Findings, store.Finding{Pkg: fmt.Sprintf("p%d-%d", b.n, i), Installed: "1", VulnID: fmt.Sprintf("CVE-%d-%d", b.n, i), Severity: b.sev, Status: "affected"})
	}
	return r, nil
}

func kernelHostSnapshot(t *testing.T, kernels int) store.HostSnapshot {
	t.Helper()
	h := host("a", d12, "5")
	h.Packages = kernelHost(h.Packages, kernels)
	return h
}

func TestScannerMergesBatchesAndFailsWholeOnOne(t *testing.T) {
	sc, _, st, _ := newScanner(t)
	eng := &batchEngine{fakeEngine: *newFake(), perBatch: 3, sev: "HIGH"}
	sc.Engine = eng
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{kernelHostSnapshot(t, 2)}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	hs, _ := st.HostStatus(ctx)
	if eng.n != 7 || hs[0].Findings.High != 21 || len(hs[0].ScanLimits) != 0 {
		t.Fatalf("batches=%d %+v", eng.n, hs[0])
	}
	// One failed batch fails the whole scan, naming the batch and the cause.
	sc2, _, st2, _ := newScanner(t)
	eng2 := &batchEngine{fakeEngine: *newFake(), perBatch: 3, sev: "HIGH", failAt: 4}
	sc2.Engine = eng2
	if err := st2.ReplaceSnapshot(ctx, []store.HostSnapshot{kernelHostSnapshot(t, 2)}); err != nil {
		t.Fatal(err)
	}
	sc2.Once(ctx)
	hs, _ = st2.HostStatus(ctx)
	ss, _, _ := st2.GetScanState(ctx, "a")
	if hs[0].ScanState != store.ScanFailed || hs[0].CoverageState != store.StateUnknown ||
		!strings.Contains(ss.Error, "batch 4 of 7") || !strings.Contains(ss.Error, "out of memory") {
		t.Errorf("%+v %+v", hs[0], ss)
	}
}

func TestFindingsCutOffIsAVisibleLimit(t *testing.T) {
	// Merged batches above MaxFindings: the lowest severities go, the limit is recorded.
	r := Report{}
	for i := 0; i < MaxFindings+10; i++ {
		sev := "LOW"
		if i%1000 == 999 {
			sev = "CRITICAL"
		}
		r.Findings = append(r.Findings, store.Finding{VulnID: fmt.Sprintf("CVE-%d", i), Severity: sev})
	}
	crit := 0
	for _, f := range r.Findings {
		if f.Severity == "CRITICAL" {
			crit++
		}
	}
	r.capFindings()
	got := 0
	for _, f := range r.Findings {
		if f.Severity == "CRITICAL" {
			got++
		}
	}
	if len(r.Findings) != MaxFindings || !r.Capped || got != crit {
		t.Fatalf("len=%d capped=%v critical %d of %d kept", len(r.Findings), r.Capped, got, crit)
	}
	// The scanner turns it into the host limit, not covered, no proposal verified by absence.
	eng := newFake()
	eng.capped = true
	h := scanOnce(t, eng, d12)
	if !slices.Equal(h.ScanLimits, []string{store.LimitFindingsCapped}) || h.CoverageState != store.StateUnknown {
		t.Errorf("%+v", h)
	}
}
