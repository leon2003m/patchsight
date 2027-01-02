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
	for _, c := range []struct{ file, tmpl, prefix string }{
		{"patchsight-status-template.yaml", "PatchSight status", "patchsight"},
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
	if prefix == "patchsight" {
		checkActNowTrigger(t, string(raw))
	}
	// unknown stays visible: a trigger fires when no scan time arrives
	if !strings.Contains(string(raw), "nodata(/"+tmpl+"/"+prefix+".status[last_scan_ok_ts,{#HOST}]") {
		t.Error("no-scan-result trigger missing")
	}
}

// The HIGH trigger must follow the act_now count (a fix exists), not the plain critical count
// (which includes findings without a fix and never clears). The critical trigger stays, quiet.
func checkActNowTrigger(t *testing.T, raw string) {
	t.Helper()
	trigs := raw[strings.Index(raw, "trigger_prototypes:"):]
	block := func(name string) string {
		i := strings.Index(trigs, "name: '"+name+"'")
		if i < 0 {
			t.Errorf("trigger %q missing", name)
			return ""
		}
		start := strings.LastIndex(trigs[:i], "- uuid: ")
		end := strings.Index(trigs[i:], "\n            - uuid: ")
		if end < 0 {
			end = len(trigs) - i
		}
		return trigs[start : i+end]
	}
	act := block("PatchSight: {#HOST} has {ITEM.LASTVALUE} findings to patch now")
	for _, want := range []string{"findings_act_now,{#HOST}])>0", "priority: HIGH", "{$PW.URL}/hosts/{#HOST}", "assessment", "install the available updates"} {
		if !strings.Contains(act, want) {
			t.Errorf("act now trigger lacks %q:\n%s", want, act)
		}
	}
	crit := block("PatchSight: {#HOST} has critical findings")
	if !strings.Contains(crit, "findings_critical,{#HOST}])>0") || !strings.Contains(crit, "priority: INFO") || !strings.Contains(crit, "without a fix") {
		t.Errorf("critical trigger must be INFO and say it includes findings without a fix:\n%s", crit)
	}
	for _, k := range []string{"findings_act_now"} {
		if !strings.Contains(raw, "key: 'patchsight.status["+k+",{#HOST}]'") {
			t.Errorf("item %s missing", k)
		}
	}
	if !strings.Contains(raw, "macro: '{$PW.URL}'") {
		t.Error("{$PW.URL} macro missing")
	}
}
