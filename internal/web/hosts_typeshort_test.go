package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The long machine type text of a system container wrapped to six lines in every row of
// the host list (11 of 23 hosts on a real fleet). The table cell is short; the full text is
// the tooltip.
func TestHostListShowsShortMachineType(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "ct1", ZabbixID: "9", VirtContainer: "lxc", VirtMachine: "none"}}); err != nil {
		t.Fatal(err)
	}
	b := getBody(t, e, viewer, "/hosts")
	if !strings.Contains(b, `<td class="flow" title="Container host / system container (LXC, agent in a container)">LXC container</td>`) {
		t.Error("the host list does not show the short machine type with the full text as tooltip")
	}
}
