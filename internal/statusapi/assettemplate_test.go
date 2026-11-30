package statusapi

import (
	"os"
	"strings"
	"testing"
)

// The external asset items read the "assets" and "feeds" objects, which the API
// leaves out when there is no assets file. A missing path must give no value
// (discard), never an unsupported item; and a stale feed is a trigger.
func TestStatusTemplateHasAssetItemsAndTriggers(t *testing.T) {
	for _, tc := range []struct{ file, tmpl, prefix string }{
		{"patchsight-status-template.yaml", "PatchSight status", "patchsight"},
		{"patchwarden-status-template.yaml", "patchwarden status", "patchwarden"}, // legacy name, remove after migration
	} {
		t.Run(tc.prefix, func(t *testing.T) { checkAssetTemplate(t, tc.file, tc.tmpl, tc.prefix) })
	}
}

func checkAssetTemplate(t *testing.T, file, tmpl, prefix string) {
	raw, err := os.ReadFile("../../lab/zabbix/" + file)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	parts := strings.Split(src, "\n        - uuid: ")
	for key, path := range map[string]string{
		prefix + ".assets[affected]":        "$.assets.affected",
		prefix + ".assets[assess]":          "$.assets.assess",
		prefix + ".assets[review_due]":      "$.assets.review_due",
		prefix + ".assets[version_unknown]": "$.assets.version_unknown",
		prefix + ".feeds[stale]":            "$.feeds.stale",
	} {
		var blk string
		for _, p := range parts {
			if strings.Contains(p, "key: '"+key+"'") {
				blk = p
			}
		}
		if blk == "" {
			t.Errorf("%s: item not found", key)
			continue
		}
		if !strings.Contains(blk, "type: DEPENDENT") || !strings.Contains(blk, "- '"+path+"'") ||
			!strings.Contains(blk, "error_handler: DISCARD_VALUE") || strings.Contains(blk, "CUSTOM_ERROR") {
			t.Errorf("%s: must be a dependent item on %s that discards a missing value", key, path)
		}
	}
	for _, want := range []string{
		"last(/" + tmpl + "/" + prefix + ".feeds[stale])>0",
		"last(/" + tmpl + "/" + prefix + ".assets[affected])>0",
		"last(/" + tmpl + "/" + prefix + ".assets[assess])>0",
		"last(/" + tmpl + "/" + prefix + ".assets[review_due])>0",
		"last(/" + tmpl + "/" + prefix + ".assets[version_unknown])>0",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("trigger %q missing", want)
		}
	}
	// every uuid is unique
	seen := map[string]bool{}
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "uuid: "); i >= 0 {
			u := strings.TrimSpace(line[i+6:])
			if seen[u] {
				t.Errorf("duplicate uuid %s", u)
			}
			seen[u] = true
		}
	}
}
