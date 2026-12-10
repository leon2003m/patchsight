package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestStaleItemsMarkerAndBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Stale: []string{"patchsight.dpkg"},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		ContainersKnown: true, Lang: &inventory.LangScan{}}}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	for _, want := range []string{"<code>patchsight.dpkg</code>", "older than 24 hours", "not fully covered"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	if strings.Contains(body, "cut off") {
		t.Error("stale banner must not use the cut off wording")
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(list, ">incomplete<") || !strings.Contains(list, "older than 24 hours") || strings.Contains(list, "cut off") {
		t.Errorf("host list:\n%s", list)
	}
}

// Many stale items are one collapsed line with plain names; the raw keys are in the detail.
func TestStaleItemsCollapsedWithPlainNames(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	keys := []string{"patchsight.dpkg", "patchsight.apt.upgradable", "patchsight.docker.containers", "patchsight.lang", "system.sw.os.get"}
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Stale: keys}}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	i := strings.Index(body, `class="note warn staleitems"`)
	if i < 0 {
		t.Fatal("no stale items note")
	}
	head := body[i : i+strings.Index(body[i:], "</summary>")]
	if strings.Contains(head, " open") || strings.Contains(head, "<code>") {
		t.Errorf("five stale items must be collapsed and the summary must not show raw keys: %s", head)
	}
	for _, want := range []string{"5 inventory items older than 24 hours", "installed packages", "container list", "operating system", "<code>patchsight.docker.containers</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
}
