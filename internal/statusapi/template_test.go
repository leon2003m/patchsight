package statusapi

import (
	"os"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The API reports unknown as JSON null (never 0, never a NaN string). Zabbix turns a JSONPath
// null into the text "null", and Date.parse("null") into "NaN": a numeric item then goes
// unsupported. The template must discard those values instead (no value, not unsupported,
// not 0); the unknown is raised by triggers. This pins both halves.
func TestUnknownIsNullNeverNaN(t *testing.T) {
	// a discovered host without inventory (not an agent host), and a scanned host with unknown coverage
	h := Handler(fakeSrc{hs: []store.HostStatus{
		{Name: "lm-web-checks", ScanState: store.ScanNever, CoverageState: store.StateUnknown},
		{Name: "web1", ScanState: store.ScanOK, LastScanOK: time.Date(2026, 11, 8, 9, 0, 0, 0, time.UTC),
			Findings: &store.Severities{}, CoverageState: store.StateUnknown},
	}}, Health{}, fixed)
	body := do(h, "GET", "/api/v1/status").Body.String()
	if strings.Contains(body, "NaN") || strings.Contains(body, `"not_covered":0`) {
		t.Fatalf("unknown must be null: %s", body)
	}
	for _, want := range []string{`"findings":null`, `"last_scan_ok":null`, `"not_covered":null`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
}

func TestStatusTemplateDiscardsNullForNumericItems(t *testing.T) {
	// The new template and the old one (legacy name, remove after migration) are served in parallel.
	for _, c := range []struct{ file, tmpl, prefix string }{
		{"patchsight-status-template.yaml", "PatchSight status", "patchsight"},
		{"patchwarden-status-template.yaml", "patchwarden status", "patchwarden"},
	} {
		t.Run(c.prefix, func(t *testing.T) { checkStatusTemplate(t, "../../lab/zabbix/"+c.file, c.tmpl, c.prefix) })
	}
}

func checkStatusTemplate(t *testing.T, file, tmpl, prefix string) {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(raw), "\n            - uuid: ")
	for _, k := range []string{"findings_critical", "findings_high", "findings_medium", "findings_low",
		"findings_unknown", "not_covered", "last_scan_ok_ts", "reboot_required"} {
		var blk string
		for _, p := range parts {
			if strings.Contains(p, "key: '"+prefix+".status["+k+",{#HOST}]'") {
				blk = p
			}
		}
		if blk == "" {
			t.Errorf("%s: item prototype not found", k)
			continue
		}
		if !strings.Contains(blk, "type: NOT_MATCHES_REGEX") || !strings.Contains(blk, "'^(null|NaN)$'") ||
			!strings.Contains(blk, "error_handler: DISCARD_VALUE") || strings.Contains(blk, "CUSTOM_ERROR") {
			t.Errorf("%s: numeric item must discard null/NaN and no-match instead of going unsupported", k)
		}
	}
	// unknown stays visible: a trigger fires when no scan time arrives
	if !strings.Contains(string(raw), "nodata(/"+tmpl+"/"+prefix+".status[last_scan_ok_ts,{#HOST}]") {
		t.Error("no-scan-result trigger missing")
	}
}
