package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The host list has a "Reboot needed" column (yes / no / unknown) in place of the
// last report time, and the column sorts over all hosts: needed first, then unknown.
func TestHostListRebootColumn(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	yes, no := true, false
	snaps := []store.HostSnapshot{
		{Name: "a-noreboot", ZabbixID: "11", RebootRequired: &no},
		{Name: "b-unknown", ZabbixID: "12"},
		{Name: "c-reboot", ZabbixID: "13", RebootRequired: &yes},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(list, "Reboot needed") || strings.Contains(list, "Last report") {
		t.Errorf("host list header: want Reboot needed, not Last report:\n%s", list)
	}
	for _, want := range []string{`<strong>yes</strong>`, `<td class="flow">no</td>`, `<span class="mut">unknown</span></td>`} {
		if !strings.Contains(list, want) {
			t.Errorf("host list lacks %q:\n%s", want, list)
		}
	}
	order := func(dir string) []int {
		b := do(e, "GET", "/hosts?sort=reboot&dir="+dir, viewer, nil).Body.String()
		return []int{strings.Index(b, "c-reboot"), strings.Index(b, "b-unknown"), strings.Index(b, "a-noreboot")}
	}
	if o := order("desc"); !(o[0] >= 0 && o[0] < o[1] && o[1] < o[2]) {
		t.Errorf("desc order: want reboot, unknown, no reboot; positions %v", o)
	}
	if o := order("asc"); !(o[2] >= 0 && o[2] < o[1] && o[1] < o[0]) {
		t.Errorf("asc order: want no reboot, unknown, reboot; positions %v", o)
	}
}
