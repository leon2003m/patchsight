package proposalnotify

import (
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// The lines shown before "... and N more" are the worst CVEs, not the lowest
// CVE ids: a [CRITICAL] message must show its CRITICAL target.
func TestOpenTextListsWorstFirst(t *testing.T) {
	var p store.Proposal
	for i := range 8 {
		p.Targets = append(p.Targets, store.ProposalTarget{VulnID: fmt.Sprintf("CVE-2010-%04d", i), Pkg: "libssl3", Severity: "LOW"})
	}
	p.Targets = append(p.Targets,
		store.ProposalTarget{VulnID: "CVE-2026-9999", Pkg: "bash", Severity: "CRITICAL"},
		store.ProposalTarget{VulnID: "CVE-2025-1111", Pkg: "bash", Severity: "high"})
	txt := openText(p, "", proprank.FixData{})
	var lines []string
	for _, l := range strings.Split(txt, "\n") {
		if strings.HasPrefix(l, "CVE-") {
			lines = append(lines, l)
		}
	}
	if !strings.HasPrefix(lines[0], "CVE-2026-9999 ") || !strings.HasPrefix(lines[1], "CVE-2025-1111 ") {
		t.Fatalf("worst targets not first:\n%s", txt)
	}
	if !strings.Contains(txt, "... and 5 more") {
		t.Fatalf("truncation line missing:\n%s", txt)
	}
	if p.Targets[0].VulnID != "CVE-2010-0000" {
		t.Fatal("openText reordered the proposal's own targets")
	}
}

func TestOpenTextNoEffectSeverityNote(t *testing.T) {
	p := store.Proposal{Host: "ct1", Targets: []store.ProposalTarget{
		{VulnID: "CVE-1", Pkg: "linux-image-6.1.0-18-amd64", Severity: "CRITICAL"},
		{VulnID: "CVE-2", Pkg: "bash", Severity: "LOW"}}}
	ct := proprank.FixData{"ct1": {Container: "lxc"}}
	if !noEffectOnlyTop(p, ct) {
		t.Fatal("top severity only from container kernel: note expected")
	}
	if noEffectOnlyTop(p, proprank.FixData{}) {
		t.Fatal("no container info: no note")
	}
	p.Targets[1].Severity = "CRITICAL"
	if noEffectOnlyTop(p, ct) {
		t.Fatal("a real package is as severe: no note")
	}
}
