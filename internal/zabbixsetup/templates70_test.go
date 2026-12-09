package zabbixsetup

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The 7.0 files in lab/zabbix/7.0 are generated from the 8.0 files in lab/zabbix with
// ConvertTemplate, the same conversion `patchsight setup-zabbix` does for a 7.x server.
// Regenerate: make zabbix70 (sets PW_UPDATE_ZBX70=1). Without it the test fails on drift.

var shippedTemplates = []string{"patchsight-template.yaml", "patchsight-status-template.yaml"}

// keys70 are the YAML keys the shipped templates may use. Each one is part of the Zabbix 7.0
// export format. A key outside this list can be 8.0-only: check it against the 7.0 format before
// it is added here.
var keys70 = map[string]bool{
	"zabbix_export": true, "version": true, "template_groups": true, "templates": true, "uuid": true,
	"name": true, "template": true, "description": true, "groups": true, "items": true, "key": true,
	"type": true, "timeout": true, "delay": true, "history": true, "trends": true, "value_type": true,
	"units": true, "tags": true, "tag": true, "value": true, "preprocessing": true, "parameters": true,
	"error_handler": true, "error_handler_params": true, "master_item": true, "triggers": true,
	"expression": true, "priority": true, "recovery_mode": true, "manual_close": true, "macros": true,
	"macro": true, "discovery_rules": true, "lld_macro_paths": true, "lld_macro": true, "path": true,
	"item_prototypes": true, "trigger_prototypes": true, "lifetime": true, "url": true,
	"authtype": true, "username": true, "password": true, "follow_redirects": true,
}

var yamlKey = regexp.MustCompile(`^\s*(?:- )?([a-z_]+):`)

func TestShippedTemplates70(t *testing.T) {
	update := os.Getenv("PW_UPDATE_ZBX70") == "1"
	for _, name := range shippedTemplates {
		src, err := os.ReadFile(filepath.Join("..", "..", "lab", "zabbix", name)) // #nosec G304 -- fixed names
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "version: '8.0'") {
			t.Fatalf("%s: no 8.0 format line", name)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if m := yamlKey.FindStringSubmatch(line); m != nil && !keys70[m[1]] {
				t.Errorf("%s:%d: key %q is not in the 7.0 key list (keys70)", name, i+1, m[1])
			}
		}
		want := ConvertTemplate(string(src), "7.0")
		if strings.Contains(want, "version: '8.0'") || !strings.Contains(want, "version: '7.0'") {
			t.Fatalf("%s: conversion left the wrong format line", name)
		}
		dst := filepath.Join("..", "..", "lab", "zabbix", "7.0", name)
		if update {
			if err := os.WriteFile(dst, []byte(want), 0o644); err != nil { // #nosec G306 -- public template
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(dst) // #nosec G304 -- fixed names
		if err != nil {
			t.Fatalf("%s: %v (run make zabbix70)", dst, err)
		}
		if string(got) != want {
			t.Errorf("%s differs from the 8.0 source: run make zabbix70", dst)
		}
	}
}
