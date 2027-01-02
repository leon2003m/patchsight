package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

func fwMatchWeb(t *testing.T, match bool) *leakEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "fw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "alpha-1", ZabbixID: "1", TenantID: "a"}, {Name: "bravo-1", ZabbixID: "2", TenantID: "b"}}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	for _, h := range []string{"alpha-1", "bravo-1"} {
		sc := inventory.FirmwareScan{Format: 1, GeneratedAt: at, System: inventory.FirmwareSystem{Vendor: "Dell Inc.", Product: "PowerEdge R740"}, Items: []inventory.FirmwareItem{
			{Kind: "bios", ID: "bios", Name: "System BIOS/UEFI", Vendor: "Dell Inc.", Model: "PowerEdge R740", Version: "2.17.1", Source: "dmi"},
			{Kind: "bmc", ID: "bmc", Name: "Baseboard management controller", Vendor: "Dell Inc.", Model: "IPMI product id 256", Version: "6.10.30.00", Source: "ipmitool"}}}
		if _, err := st.RecordFirmwareScan(ctx, h, sc, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	aid := store.FirmwareAssetID("a", "o", "dell", "poweredge_r740_firmware", "2.17.1")
	if err := st.SaveNVD(ctx, "o:dell:poweredge_r740_firmware", []store.NVDRow{{CVE: "CVE-2026-9001", CVSS: 8, Configs: "[]", Modified: "2026-01-01T00:00:00Z"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceAssetFindings(ctx, aid, []store.AssetFinding{{AssetID: aid, VulnID: "CVE-2026-9001", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "firmware reason alpha"}}); err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Assets: true, Firmware: true, FirmwareMatch: match,
		Tenants: []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer", AdminGroup: "pw-a-admin"}, {ID: "b", ViewerGroup: "pw-b-viewer", AdminGroup: "pw-b-admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &leakEnv{env: &env{srv: srv, h: srv.Handler(), st: st}}
}

func TestFirmwareMatchingPageAndHostCard(t *testing.T) {
	t.Parallel()
	e := fwMatchWeb(t, true)
	code, body := e.get(t, uAViewer, "/firmware/matching")
	if code != http.StatusOK {
		t.Fatalf("matching page: %d", code)
	}
	for _, want := range []string{"cpe:2.3:o:dell:poweredge_r740_firmware", "(guess)", "covered", "firmware reason alpha", "CVE-2026-9001", "not covered: no CPE"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, `action="/firmware/matching/confirm"`) {
		t.Error("a viewer sees the confirm form")
	}
	// Tenant a sees its models only: tenant b's rows would show a second CPE row.
	if n := strings.Count(body, "cpe:2.3:o:dell:poweredge_r740_firmware"); n != 1 {
		t.Errorf("tenant a sees %d rows with the CPE, want 1", n)
	}
	_, body = e.get(t, uAAdmin, "/firmware/matching")
	if !strings.Contains(body, `action="/firmware/matching/confirm"`) {
		t.Error("tenant admin lacks the confirm form")
	}
	// Host card.
	_, body = e.get(t, uAViewer, "/hosts/alpha-1")
	for _, want := range []string{"CVE check", "CVE-2026-9001", "not covered: no CPE"} {
		if !strings.Contains(body, want) {
			t.Errorf("host card lacks %q", want)
		}
	}
}

func TestFirmwareMatchingConfirmRoles(t *testing.T) {
	t.Parallel()
	e := fwMatchWeb(t, true)
	form := url.Values{"tenant": {"a"}, "kind": {"bmc"}, "vendor": {"Dell Inc."}, "model": {"IPMI product id 256"}, "part": {"o"}, "cpe_vendor": {"dell"}, "cpe_product": {"idrac9_firmware"}}
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "g-viewer": uGViewer} {
		if c := e.postForm(t, h, "/firmware/matching/confirm", form).Code; c != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, c)
		}
	}
	// An admin of tenant b cannot confirm a model of tenant a.
	if c := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/firmware/matching/confirm", form).Code; c != http.StatusForbidden {
		t.Errorf("other tenant's admin: %d, want 403", c)
	}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("cpe_product", "a:b")
	if c := e.postForm(t, uAAdmin, "/firmware/matching/confirm", bad).Code; c != http.StatusBadRequest {
		t.Errorf("invalid cpe: %d, want 400", c)
	}
	if c := e.postForm(t, uAAdmin, "/firmware/matching/confirm", form).Code; c != http.StatusSeeOther {
		t.Fatalf("tenant admin: %d", c)
	}
	_, body := e.get(t, uAViewer, "/firmware/matching")
	if !strings.Contains(body, "idrac9_firmware") || !strings.Contains(body, "confirmed") || !strings.Contains(body, "a-admin@x") {
		t.Error("the statement is not shown with its author")
	}
	ms, _ := e.st.ListFirmwareModelsScoped(context.Background(), store.AllScope)
	var id int64
	for _, m := range ms {
		if m.OverrideID != 0 {
			id = m.OverrideID
		}
	}
	rm := url.Values{"tenant": {"a"}, "id": {itoa(id)}}
	noBox := e.postForm(t, uAAdmin, "/firmware/matching/remove", url.Values{"tenant": {"a"}, "id": {itoa(id)}})
	if noBox.Code != http.StatusBadRequest || !strings.Contains(noBox.Body.String(), "Tick the box to confirm the removal, then try again.") {
		t.Errorf("remove without the box: %d", noBox.Code)
	}
	rm.Set("understand", "1")
	if c := e.postForm(t, uAAdmin, "/firmware/matching/remove", rm).Code; c != http.StatusSeeOther {
		t.Errorf("remove: %d", c)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestFirmwareMatchingOffByDefault(t *testing.T) {
	t.Parallel()
	e := fwMatchWeb(t, false)
	if code, _ := e.get(t, uGViewer, "/firmware/matching"); code != http.StatusNotFound {
		t.Errorf("page with the switch off: %d, want 404", code)
	}
	if c := e.postForm(t, uGAdmin, "/firmware/matching/confirm", url.Values{}).Code; c != http.StatusNotFound && c != http.StatusMethodNotAllowed {
		t.Errorf("confirm with the switch off: %d", c)
	}
	_, body := e.get(t, uGViewer, "/hosts/alpha-1")
	if strings.Contains(body, "CVE check") {
		t.Error("host card shows the CVE check with the switch off")
	}
}
