package web

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

var firmwareSeedAt = time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)

func fwSeedItem(kind, id, name, vendor, model, version, date string) inventory.FirmwareItem {
	return inventory.FirmwareItem{Kind: kind, ID: id, Name: name, Vendor: vendor, Model: model, Version: version, Date: date, Source: "dmi"}
}

// seedFirmware stores firmware data for host-a (BIOS updated once, BMC, NIC), host-b (HPE BIOS), a
// virtual host and one stale host. host-d never sent the item.
func seedFirmware(t testing.TB, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	rec := func(host string, at time.Time, virt string, items ...inventory.FirmwareItem) {
		t.Helper()
		sc := inventory.FirmwareScan{Format: 1, GeneratedAt: at, Virtual: virt, Items: items, System: inventory.FirmwareSystem{Vendor: "Dell Inc.", Product: "PowerEdge R740"}}
		if _, err := st.RecordFirmwareScan(ctx, host, sc, at); err != nil {
			t.Fatal(err)
		}
	}
	rec("host-a", firmwareSeedAt.Add(-72*time.Hour), "", fwSeedItem("bios", "bios", "System BIOS/UEFI", "Dell Inc.", "PowerEdge R740", "2.17.1", "2022-11-02"))
	rec("host-a", firmwareSeedAt, "",
		fwSeedItem("bios", "bios", "System BIOS/UEFI", "Dell Inc.", "PowerEdge R740", "2.18.1", "2023-04-12"),
		fwSeedItem("bmc", "bmc", "Baseboard management controller", "DELL Inc", "IPMI product id 256", "7.00", ""),
		fwSeedItem("nic", "eno1", "NIC eno1", "pci:14e4", "bnxt_en", "214.0.253.1", ""))
	rec("host-b", firmwareSeedAt, "", fwSeedItem("bios", "bios", "System BIOS/UEFI", "HPE", "ProLiant DL380 Gen10", "U30 v2.50", "2022-01-02"),
		fwSeedItem("disk", "nvme0", "NVMe nvme0", "pci:144d", "<script>alert(1)</script>", "1.2.3", ""))
	rec("host-c", firmwareSeedAt, "kvm")
	rec("host-e", firmwareSeedAt, "", fwSeedItem("bios", "bios", "System BIOS/UEFI", "Dell Inc.", "OldBox", "1.0", ""))
	if _, err := st.RecordFirmwareGaps(ctx, map[string]string{"host-e": "the scan on the host is older than the limit (72h0m0s)"}, firmwareSeedAt); err != nil {
		t.Fatal(err)
	}
}

func firmwareHostOrder(body string) []string {
	if i := strings.Index(body, `id="firmware"`); i >= 0 {
		body = body[i:]
	}
	if i := strings.Index(body, `id="changes"`); i >= 0 {
		body = body[:i]
	}
	var out []string
	for _, m := range regexp.MustCompile(`data-label="Host"><a href="/hosts/([^"]+)"`).FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestFirmwarePage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	hosts := []store.HostSnapshot{{Name: "host-a", ZabbixID: "1"}, {Name: "host-b", ZabbixID: "2"}, {Name: "host-c", ZabbixID: "3"}, {Name: "host-d", ZabbixID: "4"}, {Name: "host-e", ZabbixID: "5"}}
	if err := e.st.ReplaceSnapshot(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	get := func(path, group string) (int, string) {
		w := do(e, "GET", path, hdr("a@x", group), nil)
		return w.Code, w.Body.String()
	}
	// nothing yet: an empty state that does not say "up to date"
	code, body := get("/firmware", "patchsight-viewer")
	if code != 200 || !strings.Contains(body, "No firmware data yet") || !strings.Contains(body, "not a result that says") {
		t.Fatalf("empty page: %d", code)
	}
	if !strings.Contains(body, `href="/firmware"`) {
		t.Error("nav entry missing")
	}
	seedFirmware(t, e.st)

	_, body = get("/firmware", "patchsight-viewer")
	for _, want := range []string{"2.18.1", "U30 v2.50", "7.00", "214.0.253.1", `href="/hosts/host-a"`, "data-serversort", "Items per page", "2023-04-12"} {
		if !strings.Contains(body, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	list := body[strings.Index(body, `id="firmware"`):strings.Index(body, `id="changes"`)]
	if strings.Contains(list, "2.17.1") || strings.Contains(body, "OldBox") {
		t.Error("an old version or the data of a stale host is listed as current")
	}
	if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&lt;script&gt;") {
		t.Error("untrusted text is not escaped")
	}
	// coverage: host-d never sent, host-e is stale, host-c is virtual (not a gap)
	if !strings.Contains(body, "2 hosts are not covered") || !strings.Contains(body, `id="notcovered"`) || !strings.Contains(body, "older than the limit") || !strings.Contains(body, "1 virtual") {
		t.Errorf("coverage text wrong")
	}
	if i := strings.Index(body, `id="notcovered"`); i < 0 || strings.Contains(body[i:], "host-c") {
		t.Error("virtual host is flagged as not covered")
	}
	// history: the BIOS update of host-a
	if !strings.Contains(body, `id="changes"`) || !strings.Contains(body, "2.17.1 &rarr; 2.18.1") && !strings.Contains(body, "2.17.1 → 2.18.1") {
		t.Error("history of the BIOS update missing")
	}
	// filters
	_, body = get("/firmware?vendor=hpe", "patchsight-viewer")
	if got := firmwareHostOrder(body); len(got) != 1 || got[0] != "host-b" {
		t.Errorf("vendor filter: %v", got)
	}
	_, body = get("/firmware?kind=bmc", "patchsight-viewer")
	if got := firmwareHostOrder(body); len(got) != 1 || got[0] != "host-a" {
		t.Errorf("kind filter: %v", got)
	}
	_, body = get("/firmware?version=2.18&model=r740", "patchsight-viewer")
	if got := firmwareHostOrder(body); len(got) != 1 {
		t.Errorf("version+model filter: %v", got)
	}
	// server-side sort over all rows, both directions, on every column
	for _, c := range []struct{ q, first string }{
		{"sort=host&dir=desc", "host-b"}, {"sort=vendor&dir=asc", "host-a"}, {"sort=vendor&dir=desc", "host-a"},
		{"sort=version&dir=asc", "host-b"}, {"sort=date&dir=desc", "host-a"}, {"sort=model&dir=asc", "host-b"},
		{"sort=component&dir=asc", "host-a"},
	} {
		_, body = get("/firmware?"+c.q, "patchsight-viewer")
		if got := firmwareHostOrder(body); len(got) != 5 || got[0] != c.first {
			t.Errorf("%s: %v", c.q, got)
		}
	}
	// every header is a sort link, the order is kept by the links
	_, body = get("/firmware?sort=vendor&dir=asc&per=25", "patchsight-viewer")
	for _, label := range []string{"Host", "Component", "Vendor", "Model", "Version", "Date"} {
		if !regexp.MustCompile(`<th[^>]*><a class="sortlink" href="[^"]*sort=[a-z]+[^"]*">` + label).MatchString(body) {
			t.Errorf("header %s is not a sort link", label)
		}
	}
	// bad parameters never fail
	for _, q := range []string{"sort=x%27%3Bdrop", "per=999", "page=-3", "kind=%00", "host=" + strings.Repeat("a", 500)} {
		if code, _ = get("/firmware?"+q, "patchsight-viewer"); code != 200 {
			t.Errorf("%s: %d", q, code)
		}
	}
	if code, _ = get("/firmware", ""); code == 200 {
		t.Error("page open without login")
	}
}

func TestHostPageFirmwareCard(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	hosts := []store.HostSnapshot{{Name: "host-a", ZabbixID: "1"}, {Name: "host-b", ZabbixID: "2"}, {Name: "host-c", ZabbixID: "3"}, {Name: "host-d", ZabbixID: "4"}, {Name: "host-e", ZabbixID: "5"}}
	if err := e.st.ReplaceSnapshot(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	card := func(host string) string {
		w := do(e, "GET", "/hosts/"+host, hdr("a@x", "patchsight-viewer"), nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d", host, w.Code)
		}
		b := w.Body.String()
		i := strings.Index(b, `id="firmware"`)
		if i < 0 {
			return ""
		}
		j := strings.Index(b[i:], "</section>")
		return b[i : i+j]
	}
	if card("host-a") != "" {
		t.Error("the card must not show before any host sends firmware data")
	}
	seedFirmware(t, e.st)
	a := card("host-a")
	for _, want := range []string{"2.18.1", "7.00", "recent firmware change", "PowerEdge R740", `href="/firmware?host=host-a"`, `href="/firmware?host=host-a#changes"`} {
		if !strings.Contains(a, want) && !strings.Contains(a, strings.ReplaceAll(want, "&rarr;", "→")) {
			t.Errorf("host-a card lacks %q", want)
		}
	}
	// the change history is on the firmware page of the host, not on the overview card
	if strings.Contains(a, "2.17.1") {
		t.Error("the overview card lists the change history")
	}
	if w := do(e, "GET", "/firmware?host=host-a", hdr("a@x", "patchsight-viewer"), nil); !strings.Contains(w.Body.String(), "2.17.1 &rarr; 2.18.1") {
		t.Error("the firmware page of the host lacks the change")
	}
	// a host filter never shows the changes of another host
	if w := do(e, "GET", "/firmware?host=host-zz", hdr("a@x", "patchsight-viewer"), nil); strings.Contains(w.Body.String(), "2.17.1 &rarr; 2.18.1") {
		t.Error("the firmware page of another host shows the changes of host-a")
	}
	if c := card("host-c"); !strings.Contains(c, "virtual machine") || strings.Contains(c, "not up to date") {
		t.Errorf("virtual host card: %s", c)
	}
	if c := card("host-d"); !strings.Contains(c, "sends no firmware item") || !strings.Contains(c, "not up to date") {
		t.Errorf("silent host card: %s", c)
	}
	if c := card("host-e"); !strings.Contains(c, "older than the limit") || strings.Contains(c, "OldBox") {
		t.Errorf("stale host card: %s", c)
	}
}

// seedFirmwareShots stores firmware data for the host of the screenshots and one more host name.
func seedFirmwareShots(t testing.TB, st *store.Store, host string) {
	t.Helper()
	ctx := context.Background()
	rec := func(h string, at time.Time, items ...inventory.FirmwareItem) {
		t.Helper()
		sc := inventory.FirmwareScan{Format: 1, GeneratedAt: at, Items: items, System: inventory.FirmwareSystem{Vendor: "Dell Inc.", Product: "PowerEdge R740"}}
		if _, err := st.RecordFirmwareScan(ctx, h, sc, at); err != nil {
			t.Fatal(err)
		}
	}
	rec(host, firmwareSeedAt.Add(-72*time.Hour), fwSeedItem("bios", "bios", "System BIOS/UEFI", "Dell Inc.", "PowerEdge R740", "2.17.1", "2022-11-02"))
	rec(host, firmwareSeedAt,
		fwSeedItem("bios", "bios", "System BIOS/UEFI", "Dell Inc.", "PowerEdge R740", "2.18.1", "2023-04-12"),
		fwSeedItem("bmc", "bmc", "Baseboard management controller", "DELL Inc", "IPMI product id 256", "7.00", ""),
		fwSeedItem("nic", "eno1", "NIC eno1", "pci:14e4", "bnxt_en", "214.0.253.1", ""),
		fwSeedItem("disk", "nvme0", "NVMe nvme0", "pci:144d", "Dell Express Flash", "1.2.3", ""))
	rec("host-b.example.test", firmwareSeedAt, fwSeedItem("bios", "bios", "System BIOS/UEFI", "HPE", "ProLiant DL380 Gen10", "U30 v2.50", "2022-01-02"))
}

// The small, unpaged tables of /firmware (changes, hosts not covered) are sorted by
// the script: a header row of <th> only, no data-serversort. The time column sorts
// by the stored time, not by the display text.
func TestFirmwareSmallTablesSortable(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "host-a", ZabbixID: "1"}, {Name: "host-d", ZabbixID: "4"}}); err != nil {
		t.Fatal(err)
	}
	seedFirmware(t, e.st)
	body := do(e, "GET", "/firmware", hdr("a@x", "patchsight-viewer"), nil).Body.String()
	found := map[string]bool{}
	for _, card := range []string{`id="changes"`, `id="notcovered"`} {
		i := strings.Index(body, card)
		if i < 0 {
			t.Fatalf("%s missing", card)
		}
		tb := renderedTable.FindStringSubmatch(body[i:])
		if tb == nil || strings.Contains(tb[1], "data-serversort") {
			t.Fatalf("%s: no script-sorted table", card)
		}
		row := renderedRow.FindStringSubmatch(tb[2])
		if row == nil || strings.Contains(row[1], "<td") || len(renderedTH.FindAllStringSubmatch(row[1], -1)) < 2 {
			t.Errorf("%s: header row is not <th> only", card)
		}
		found[card] = true
	}
	if i := strings.Index(body, `id="changes"`); !strings.Contains(body[i:], `data-label="Time" data-sort="2026-`) {
		t.Error("time cell has no data-sort key")
	}
	if len(found) != 2 {
		t.Error("tables not checked")
	}
}
