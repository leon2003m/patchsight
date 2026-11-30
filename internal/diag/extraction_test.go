package diag

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestExtractionRecord(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	fixture(t, s, 3)
	secretText := "SECRET CVE DESCRIPTION"
	fs := []store.Finding{{Pkg: "pkgx", Installed: "1", VulnID: "CVE-X-1", Severity: "HIGH", Status: "affected", Description: secretText}}
	if err := s.SaveScan(ctx, "alpha", "h2", "db1", fs); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ExtractionCandidates(ctx, 5)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("%+v %v", jobs, err)
	}
	if err := s.SaveExtractionFailure(ctx, "CVE-X-1", jobs[0].Hash, "llm: unexpected status 503"); err != nil {
		t.Fatal(err)
	}
	snap := func(on bool) string {
		var buf bytes.Buffer
		sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), MaxFindings: 5, Extraction: on, Now: func() time.Time { return fixedNow }}
		if err := sn.Snapshot(ctx); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	if strings.Contains(snap(false), "diag_kind=extraction") {
		t.Error("an extraction record without [llm]")
	}
	out := snap(true)
	if strings.Contains(out, secretText) {
		t.Error("CVE text in the diagnostics")
	}
	lines := byKind(strings.Split(strings.TrimSpace(out), "\n"), "extraction")
	if len(lines) != 1 || !strings.Contains(lines[0], "failed=1") || !strings.Contains(lines[0], "cached=0") || !strings.Contains(lines[0], `last_error="llm: unexpected status 503"`) {
		t.Errorf("record: %v", lines)
	}
}
