package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	hiIndex  = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hiOther  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	hiAttest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

// hiServer is a fake Harbor whose repository holds the listed artifacts. The
// child digests an index lists are not artifacts of their own (a 404, as for a
// proxy cache). reports maps an artifact digest to its report body.
type hiServer struct {
	list    []map[string]any
	reports map[string]any
	hidden  map[string]bool   // listed, but the artifact lookup answers 404 (proxy cache)
	scans   []string          // digests a rescan was requested for
	status  map[string]string // scan_status per artifact digest, default Success
}

func hiArtifact(digest string, refs ...[2]string) map[string]any {
	var rs []map[string]any
	for _, r := range refs {
		osName, arch, _ := strings.Cut(r[1], "/")
		rs = append(rs, map[string]any{"child_digest": r[0], "platform": map[string]any{"os": osName, "architecture": arch}})
	}
	return map[string]any{"digest": digest, "references": rs}
}

func (h *hiServer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, "/v2/"):
			http.NotFound(w, r) // the manifest cannot be read
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/scan"):
			d := strings.TrimSuffix(p[strings.LastIndex(p, "/artifacts/")+len("/artifacts/"):], "/scan")
			h.scans = append(h.scans, d)
			w.WriteHeader(http.StatusAccepted)
		case strings.HasSuffix(p, "/artifacts"):
			_ = json.NewEncoder(w).Encode(h.list)
		case strings.HasSuffix(p, "/additions/vulnerabilities"):
			d := strings.TrimSuffix(p[strings.LastIndex(p, "/artifacts/")+len("/artifacts/"):], "/additions/vulnerabilities")
			if rep, ok := h.reports[d]; ok {
				_ = json.NewEncoder(w).Encode(rep)
				return
			}
			http.NotFound(w, r)
		default:
			d := p[strings.LastIndex(p, "/artifacts/")+len("/artifacts/"):]
			for _, a := range h.list {
				if a["digest"] == d && !h.hidden[d] {
					st := "Success"
					if v := h.status[d]; v != "" {
						st = v
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"digest": d,
						"scan_overview": map[string]any{hbMime: map[string]any{"scan_status": st}}})
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	hbCredReg = strings.TrimPrefix(srv.URL, "http://")
	return hbCredReg + "/proj/app@" + hbDigest
}

func TestHarborChildDigestUsesSinglePlatformIndex(t *testing.T) {
	hs := &hiServer{
		list:    []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"}, [2]string{hiAttest, "unknown/unknown"})},
		reports: map[string]any{hiIndex: hbReport(hbNow, hiIndex, hbVuln("CVE-2024-1", "libssl3", "1", "2", "High"))},
	}
	ref := hs.start(t)
	rep, err := hbClient().HarborReport(context.Background(), ref)
	if err != nil || len(rep.Findings) != 1 {
		t.Fatalf("%v %+v", err, rep)
	}
}

// An index with more platforms: its fresh report is used and marked.
func TestHarborChildDigestMultiPlatformIndexUsedWithNote(t *testing.T) {
	hs := &hiServer{
		list:    []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"}, [2]string{hiOther, "linux/arm64"})},
		reports: map[string]any{hiIndex: hbReport(hbNow, hiIndex, hbVuln("CVE-2024-1", "libssl3", "1", "2", "High"))},
	}
	ref := hs.start(t)
	rep, err := hbClient().HarborReport(context.Background(), ref)
	if err != nil || len(rep.Findings) != 1 || !strings.Contains(rep.Note, hiIndex) || !strings.Contains(rep.Note, "other platforms") {
		t.Fatalf("%v %+v", err, rep)
	}
}

// Without a usable report of the multi-platform index the digest stays missing.
func TestHarborChildDigestMultiPlatformIndexWithoutReport(t *testing.T) {
	hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hbDigest, "linux/amd64"}, [2]string{hiOther, "linux/arm64"})}}
	ref := hs.start(t)
	if _, err := hbClient().HarborReport(context.Background(), ref); !errors.Is(err, ErrHarborArtifactGone) {
		t.Fatalf("%v", err)
	}
}

func TestHarborChildDigestNoIndexIsGone(t *testing.T) {
	hs := &hiServer{list: []map[string]any{hiArtifact(hiIndex, [2]string{hiOther, "linux/arm64"})}}
	ref := hs.start(t)
	if _, err := hbClient().HarborReport(context.Background(), ref); !errors.Is(err, ErrHarborArtifactGone) {
		t.Fatalf("%v", err)
	}
}

// A stale report of an artifact is used, but marked (StaleAt).
func TestHarborStaleReportUsedAndMarked(t *testing.T) {
	hs := &hiServer{
		list:    []map[string]any{hiArtifact(hbDigest)},
		reports: map[string]any{hbDigest: hbReport("2020-01-01T00:00:00Z", hbDigest, hbVuln("CVE-2024-1", "a", "1", "", "High"))},
	}
	ref := hs.start(t)
	rep, err := hbClient().HarborReport(context.Background(), ref)
	if err != nil || len(rep.Findings) != 1 || rep.StaleAt.IsZero() || !strings.Contains(rep.Note, "stale") {
		t.Fatalf("%v %+v", err, rep)
	}
}
