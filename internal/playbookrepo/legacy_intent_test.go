package playbookrepo

import (
	"strings"
	"testing"
)

// Intent of the old "# patchwarden:" header fallback: a playbook written before the rename is
// never silently treated as "has no header". It is either parsed or rejected with an error that
// names the new header.
func TestLegacyHeaderNeverSilentlyIgnored(t *testing.T) {
	m, found, err := ParseHeader("---\n# patchwarden: fixes=os_update; description=old header\n")
	parsed := err == nil && found && len(m.Fixes) == 1 && m.Description == "old header"
	loud := found && err != nil && strings.Contains(err.Error(), "patchsight")
	if !parsed && !loud {
		t.Fatalf("legacy header: %+v found=%v err=%v", m, found, err)
	}
	if _, found, err := ParseHeader("# patchwarden: fixes=os_update\n# patchsight: fixes=reboot\n"); !found || err == nil {
		t.Error("a legacy and a new header together are an error")
	}
	m, found, err = ParseHeader("# patchsight: fixes=reboot; apps=nginx; description=d\n")
	if err != nil || !found || len(m.Fixes) != 1 || m.Fixes[0] != "reboot" || len(m.Apps) != 1 || m.Description != "d" {
		t.Fatalf("new header: %+v %v %v", m, found, err)
	}
	if _, found, err := ParseHeader("---\n- hosts: all\n"); found || err != nil {
		t.Fatalf("no header: %v %v", found, err)
	}
}
