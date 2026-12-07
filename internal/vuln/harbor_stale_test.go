package vuln

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const hsOld = "2026-01-01T00:00:00Z"

// staleScanner is harborScanner for a ref that a fake server already serves.
func staleScanner(t *testing.T, ref string) (*store.Store, *ImageScanner, *bytes.Buffer) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	snap := store.HostSnapshot{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "app", ImageRef: strings.SplitN(ref, "@", 2)[0] + ":1", ImageDigest: hbDigest, State: "running", ScanRef: ref}}}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	eng := &harborEngine{fakeImages: &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now().Add(-time.Hour)}}, pullErr: policyErr, h: hbClient()}
	eng.h.Now = nil
	var logs bytes.Buffer
	return st, &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(&logs, nil))}, &logs
}

// The states of a Harbor-blocked image whose report is old, empty, missing or
// broken: findings are kept and marked, no evidence is never clean, and a real
// failure stays an ERROR.
func TestImageScannerHarborStaleStates(t *testing.T) {
	oldAt := func(d string, vulns ...map[string]any) map[string]any { return hbReport(hsOld, d, vulns...) }
	vuln := hbVuln("CVE-2024-1", "libssl3", "1", "2", "High")
	// rescans lists the digests Harbor was asked to scan again (set by start).
	var rescans func() []string
	cases := []struct {
		name    string
		start   func(t *testing.T) string
		scan    string
		total   int
		level   string
		noError bool
		reason  string
		source  string
		rescan  string
	}{
		{name: "own report stale", scan: store.ImageLimited, total: 1, level: "level=WARN", noError: true, reason: "Harbor report from 2026-01-01, older than 7 days", source: "stale", rescan: hbDigest,
			start: func(t *testing.T) string {
				hs := &hbServer{status: "Success", report: oldAt(hbDigest, vuln)}
				_, ref := hs.start(t)
				rescans = func() []string {
					var out []string
					for _, r := range hs.reqs {
						if strings.HasSuffix(r, "/scan") {
							out = append(out, hbDigest)
						}
					}
					return out
				}
				return ref
			}},
		{name: "own report stale and empty", scan: store.ImageMissing, level: "level=WARN", noError: true, reason: store.NotInRegistryPrefix,
			start: func(t *testing.T) string {
				_, ref := (&hbServer{status: "Success", report: oldAt(hbDigest)}).start(t)
				return ref
			}},
		{name: "artifact 404 everywhere", scan: store.ImageMissing, level: "not in Harbor", noError: true, reason: store.NotInRegistryPrefix,
			start: func(t *testing.T) string { _, ref := (&hbServer{gone: true}).start(t); return ref }},
		{name: "artifact 404, stale index hop with findings", scan: store.ImageLimited, total: 1, level: "level=WARN", noError: true, reason: "older than 7 days", source: hiIndex, rescan: hiIndex,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"}, [2]string{hiAttest, "unknown/unknown"})},
					reports: map[string]any{hiIndex: oldAt(hiIndex, vuln)}}
				ref := hs.start(t)
				rescans = func() []string { return hs.scans }
				return ref
			}},
		{name: "artifact 404, stale multi-platform index keeps the note", scan: store.ImageLimited, total: 1, level: "level=WARN", noError: true, reason: "older than 7 days", source: "other platforms",
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"}, [2]string{hiOther, "linux/arm64"})},
					reports: map[string]any{hiIndex: oldAt(hiIndex, vuln)}}
				return hs.start(t)
			}},
		{name: "artifact 404, stale child hop with findings", scan: store.ImageLimited, total: 1, level: "level=WARN", noError: true, reason: "older than 7 days", source: hiOther, rescan: hiOther,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hbDigest, [2]string{hiOther, "linux/amd64"}), hiArtifact(hiOther)},
					hidden:  map[string]bool{hbDigest: true},
					reports: map[string]any{hiOther: oldAt(hiOther, vuln)}}
				ref := hs.start(t)
				rescans = func() []string { return hs.scans }
				return ref
			}},
		{name: "artifact 404, stale empty child hop", scan: store.ImageMissing, level: "level=WARN", noError: true, reason: store.NotInRegistryPrefix,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hbDigest, [2]string{hiOther, "linux/amd64"}), hiArtifact(hiOther)},
					hidden: map[string]bool{hbDigest: true}, reports: map[string]any{hiOther: oldAt(hiOther)}}
				return hs.start(t)
			}},
		{name: "artifact 404, stale empty index hop", scan: store.ImageMissing, level: "level=WARN", noError: true, reason: store.NotInRegistryPrefix,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"})},
					reports: map[string]any{hiIndex: oldAt(hiIndex)}}
				return hs.start(t)
			}},
		{name: "Harbor scan status Error on the digest itself", scan: store.ImageFailed, level: "level=WARN", noError: true, reason: "Harbor's own scan of " + hbDigest + " failed (status Error)", rescan: hbDigest,
			start: func(t *testing.T) string {
				hs := &hbServer{status: "Error"}
				_, ref := hs.start(t)
				rescans = func() []string {
					var out []string
					for _, r := range hs.reqs {
						if strings.HasSuffix(r, "/scan") {
							out = append(out, hbDigest)
						}
					}
					return out
				}
				return ref
			}},
		{name: "artifact 404, scan status Error on a child hop", scan: store.ImageFailed, level: "level=WARN", noError: true, reason: "Harbor's own scan of " + hiOther + " failed (status Error)", rescan: hiOther,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hbDigest, [2]string{hiOther, "linux/amd64"}), hiArtifact(hiOther)},
					hidden: map[string]bool{hbDigest: true}, status: map[string]string{hiOther: "Error"}}
				ref := hs.start(t)
				rescans = func() []string { return hs.scans }
				return ref
			}},
		{name: "artifact 404, scan status Error on an index hop", scan: store.ImageFailed, level: "level=WARN", noError: true, reason: "Harbor's own scan of " + hiIndex + " failed (status Error)", rescan: hiIndex,
			start: func(t *testing.T) string {
				hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"})},
					status: map[string]string{hiIndex: "Error"}}
				ref := hs.start(t)
				rescans = func() []string { return hs.scans }
				return ref
			}},
		{name: "HTTP 500", scan: store.ImageFailed, level: "level=ERROR", reason: "Harbor report is not usable",
			start: func(t *testing.T) string { _, ref := (&hbServer{fail: 500}).start(t); return ref }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rescans = nil
			ref := c.start(t)
			st, sc, logs := staleScanner(t, ref)
			sc.Once(context.Background())
			d, _, _ := st.GetHost(context.Background(), "h")
			v := d.ContainerViews[0]
			if v.Scan != c.scan || v.Total != c.total || !strings.Contains(v.Reason, c.reason) || !strings.Contains(v.Source, c.source) {
				t.Fatalf("%+v", v)
			}
			if c.scan == store.ImageFailed && strings.Contains(c.name, "status Error") && strings.Contains(v.Reason, store.NotInRegistryPrefix) {
				t.Errorf("a failed Harbor scan is not the missing state: %+v", v)
			}
			if c.scan == store.ImageLimited && (len(v.Limits) != 1 || !strings.HasPrefix(v.Limits[0], store.LimitHarborStalePrefix)) {
				t.Errorf("a stale report must be marked: %+v", v)
			}
			if !strings.Contains(logs.String(), c.level) {
				t.Errorf("want %q in the log: %s", c.level, logs)
			}
			if c.noError && strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("a known state must not log ERROR: %s", logs)
			}
			if c.rescan != "" {
				found := false
				for _, s := range rescans() {
					found = found || s == c.rescan
				}
				if !found {
					t.Errorf("no rescan of %s: %v", c.rescan, rescans())
				}
			}
		})
	}
}
