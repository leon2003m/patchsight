package mcpapi

import (
	"context"
	"fmt"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A container without an image scan shows up in list_hosts and in the coverage of check_vuln; a host whose
// containers cannot be listed says unknown (null), never 0.
func TestUnscannedImagesAreVisible(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "img-host", ZabbixID: "900", TenantID: "a", ContainersKnown: true,
			Containers: []inventory.Container{{Name: "c1", ImageRef: "reg.example/app:1", ImageDigest: fxDigest, State: "running", ScanRef: "reg.example/app@" + fxDigest}}},
		{Name: "blind-host", ZabbixID: "901", TenantID: "a"},
	}); err != nil {
		t.Fatal(err)
	}
	var hs ListHostsOut
	f.call(t, uAll, "list_hosts", map[string]any{}, &hs)
	got := map[string]*int{}
	for _, h := range hs.Hosts {
		got[h.Name] = h.ImagesUnscanned
	}
	if n := got["img-host"]; n == nil || *n != 1 {
		t.Errorf("img-host images_unscanned = %v", n)
	}
	if n := got["blind-host"]; n != nil {
		t.Errorf("blind-host images_unscanned = %d, want null", *n)
	}
	var out CheckVulnOut
	f.call(t, uAll, "check_vuln", map[string]any{"cves": []string{"CVE-2030-0001"}}, &out)
	found := false
	for _, h := range out.Coverage.Hosts {
		found = found || (h.Host == "img-host" && h.ContainersUnscanned == 1)
	}
	if !found {
		t.Errorf("coverage: %+v", out.Coverage)
	}
}

// Every next_offset a list names is accepted, also past the offset limit of list_vulns.
func TestListOffsetsPastVulnsLimit(t *testing.T) {
	f := newFixture(t, nil)
	var snaps []store.HostSnapshot
	for i := range MaxOffset + 150 {
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("bulk-%04d", i), ZabbixID: fmt.Sprint(5000 + i), TenantID: "a"})
	}
	if err := f.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"list_hosts", "list_proposals", "list_feedback"} {
		r := f.call(t, uAll, tool, map[string]any{"offset": MaxOffset + 100, "limit": 100}, nil)
		if r.errText() != "" {
			t.Errorf("%s refuses offset %d: %s", tool, MaxOffset+100, r.errText())
		}
	}
}
