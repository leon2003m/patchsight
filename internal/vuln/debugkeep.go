package vuln

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"patchsight/internal/store"
)

var reDebugHost = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// keepDebug writes the scanner input of the host (sboms) or, after the scan, a
// summary of the findings by ecosystem and status (fs) into DebugDir.
// Best effort: errors are logged.
func (s *Scanner) keepDebug(t store.ScanTarget, sboms [][]byte, fs []store.Finding) {
	if s.DebugDir == "" {
		return
	}
	if err := os.MkdirAll(s.DebugDir, 0o700); err != nil {
		s.Log.Warn("scan debug dir", "err", err)
		return
	}
	h := reDebugHost.ReplaceAllString(t.Name, "_")
	if sboms != nil {
		old, _ := filepath.Glob(filepath.Join(s.DebugDir, h+".*.cdx.json"))
		for _, o := range old {
			_ = os.Remove(o)
		}
		for i, b := range sboms {
			if err := os.WriteFile(filepath.Join(s.DebugDir, fmt.Sprintf("%s.%d.cdx.json", h, i)), b, 0o600); err != nil {
				s.Log.Warn("scan debug write", "err", err)
			}
		}
		return
	}
	counts := map[string]int{}
	for _, f := range fs {
		k := f.Ecosystem + "/" + f.Status
		if f.FixedVersion != "" {
			k += "/with-fix"
		}
		counts[k]++
	}
	b, err := json.MarshalIndent(map[string]any{"os": t.OS, "findings": len(fs), "by_status": counts}, "", " ")
	if err != nil {
		s.Log.Warn("scan debug summary", "err", err)
		return
	}
	if err := os.WriteFile(filepath.Join(s.DebugDir, h+".summary.json"), b, 0o600); err != nil {
		s.Log.Warn("scan debug write", "err", err)
	}
}
