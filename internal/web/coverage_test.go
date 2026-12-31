package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestNotCoveredSection(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	// Nothing delivered for web1: shown as unknown, never as "none found".
	body := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	if !strings.Contains(body, "What is not scanned by the CVE scan") || strings.Contains(body, "None found") {
		t.Errorf("unknown host page:\n%s", body)
	}
	if !strings.Contains(body, "Not delivered by the host") {
		t.Error("unknown state not shown")
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(list, ">unknown<") || strings.Contains(list, "none found") {
		t.Errorf("host list must say unknown:\n%s", list)
	}

	snap := []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
			Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "glpi-agent", Version: "1.21-1", Origin: "dpkg-status"}}},
			Files:  &inventory.Result[string]{Items: []string{"/opt/<img src=x>"}},
			Procs:  &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}},
		{Name: "web2", ZabbixID: "2", PackagesAt: time.Now(), Origin: &inventory.Origins{}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}},
		{Name: "web3", ZabbixID: "3", PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	body = do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	for _, want := range []string{"glpi-agent", "dpkg-status", "/opt/&lt;img src=x&gt;", "not scanned"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	if strings.Contains(body, "<img src=x>") {
		t.Error("unmanaged path not escaped")
	}
	body = do(e, "GET", "/hosts/web2/software", viewer, nil).Body.String()
	if !strings.Contains(body, "no distribution package source") {
		t.Errorf("no-distro state not shown:\n%s", body)
	}
	list = do(e, "GET", "/hosts", viewer, nil).Body.String()
	// web1: 2 uncovered; web2: origin unknown; web3: all known, none found
	for _, want := range []string{"2 item(s) are outside the CVE scan", ">unknown<", ">fresh<"} {
		if !strings.Contains(list, want) {
			t.Errorf("host list lacks %q:\n%s", want, list)
		}
	}
}
