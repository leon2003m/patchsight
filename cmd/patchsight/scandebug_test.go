package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// PATCHSIGHT_SCAN_DEBUG_DIR writes the SBOMs of all tenants to disk; the
// start log must say so.
func TestScanDebugDirWarns(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	t.Setenv("PATCHSIGHT_SCAN_DEBUG_DIR", "")
	if got := scanDebugDir(log); got != "" || buf.Len() != 0 {
		t.Fatalf("unset: dir %q, log %q", got, buf.String())
	}

	t.Setenv("PATCHSIGHT_SCAN_DEBUG_DIR", "/var/lib/patchsight/scan-debug")
	if got := scanDebugDir(log); got != "/var/lib/patchsight/scan-debug" {
		t.Fatalf("dir = %q", got)
	}
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "every tenant") || !strings.Contains(out, "/var/lib/patchsight/scan-debug") {
		t.Fatalf("no warning in the start log: %q", out)
	}
}
