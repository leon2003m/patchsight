package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// An empty "Update available" column must not read as "no updates" when the host
// did not deliver current apt data.
func TestSoftwareTabSaysWhenAptDataIsNotReported(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	pk := []inventory.Package{{Name: "curl", Version: "1", Arch: "amd64"}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "host001.example.org", ZabbixID: "1", PackagesAt: time.Now(), Packages: pk, Stale: []string{"patchsight.apt.upgradable"}},
		{Name: "host002.example.org", ZabbixID: "2", PackagesAt: time.Now(), Packages: pk},
	}); err != nil {
		t.Fatal(err)
	}
	bad := do(e, "GET", "/hosts/host001.example.org/software", viewer, nil).Body.String()
	if !strings.Contains(bad, "Update data not reported by the host") || !strings.Contains(bad, "not reported by the host</span>") {
		t.Error("stale apt item: the page does not say that the data is not reported")
	}
	ok := do(e, "GET", "/hosts/host002.example.org/software", viewer, nil).Body.String()
	if strings.Contains(ok, "not reported by the host") {
		t.Error("current apt data: the page claims it is not reported")
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if n := strings.Count(list, "the apt update data is missing, stale or incomplete"); n == 0 {
		t.Error("host list: the Data column does not say that the apt data is not reported")
	} else if !strings.Contains(list, "incomplete</span>") {
		t.Error("host list: the host without apt data is not marked incomplete")
	}
}
