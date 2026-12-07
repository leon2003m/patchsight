package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// firmwareValue is the item as pw-firmware-scan.sh writes it (generated and BIOS version per test).
func firmwareValue(generated time.Time, biosVersion string) string {
	return `#pw-v1 firmware
{"format":1,"generated":"` + generated.Format(time.RFC3339) + `","virtual":"","system":{"vendor":"Dell Inc.","product":"PowerEdge R740","board_vendor":"","board_name":""},"items":[{"kind":"bios","id":"bios","name":"System BIOS/UEFI","vendor":"Dell Inc.","model":"PowerEdge R740","version":"` + biosVersion + `","date":"2023-04-12","source":"dmi","guids":[]}],"errors":[]}
`
}

func fwEnv(t *testing.T, skip map[string]bool) *cryptoEnv {
	e := newCryptoEnv(t, skip)
	e.c.CryptoAgent = false
	e.c.Firmware = true
	e.c.FirmwareMaxAge = 72 * time.Hour
	return e
}

func (e *cryptoEnv) fwHost(name string) (store.FirmwareHost, []store.FirmwareRow, bool) {
	e.t.Helper()
	h, rows, ok, err := e.st.FirmwareHostDetail(context.Background(), store.AllScope, name)
	if err != nil {
		e.t.Fatal(err)
	}
	return h, rows, ok
}

func TestFirmwareItemIngest(t *testing.T) {
	e := fwEnv(t, map[string]bool{"4-" + KeyFirmware: true})
	e.src.values["1-"+KeyFirmware] = firmwareValue(e.now.Add(-2*time.Hour), "2.17")   // good, fresh
	e.src.values["2-"+KeyFirmware] = firmwareValue(e.now.Add(-100*time.Hour), "2.17") // older than 72 h
	e.src.values["3-"+KeyFirmware] = "pw-firmware.sh failed with exit status 1"       // script failed on the host
	e.once()

	h, rows, ok := e.fwHost("web1")
	if !ok || h.Status != store.FirmwareHostOK || len(rows) != 1 || rows[0].Version != "2.17" || h.SysProduct != "PowerEdge R740" {
		t.Fatalf("web1: %+v %+v ok=%v", h, rows, ok)
	}
	for name, want := range map[string]string{"web2": "older than the limit", "web3": "agent script"} {
		h, _, ok := e.fwHost(name)
		if !ok || h.Status != store.FirmwareHostGap || !strings.Contains(h.Reason, want) {
			t.Errorf("%s must be not covered with a reason: ok=%v %+v", name, ok, h)
		}
	}
	if _, _, ok := e.fwHost("web4"); ok {
		t.Error("web4 has no firmware item: it must have no row")
	}
	c, err := e.st.FirmwareCoverage(context.Background(), store.AllScope)
	if err != nil || c.Reporting != 1 || c.NotCovered != 3 {
		t.Errorf("coverage %+v err=%v", c, err)
	}

	// The same scan again: no second history entry. A newer scan with a BIOS update: one more.
	e.once()
	e.now = e.now.Add(24 * time.Hour)
	e.src.now = func() time.Time { return e.now }
	e.c.now = func() time.Time { return e.now }
	e.src.values["1-"+KeyFirmware] = firmwareValue(e.now.Add(-time.Hour), "2.18.1")
	e.src.values["2-"+KeyFirmware] = firmwareValue(e.now.Add(-time.Hour), "2.17")
	e.once()
	ch, _ := e.st.FirmwareChanges(context.Background(), store.AllScope, "web1", 10)
	if len(ch) != 2 || ch[0].OldVersion != "2.17" || ch[0].NewVersion != "2.18.1" {
		t.Errorf("history of web1: %+v", ch)
	}
	if h, _, _ := e.fwHost("web2"); h.Status != store.FirmwareHostOK {
		t.Errorf("web2 recovered: %+v", h)
	}

	// The item turns unsupported on web1: its old data must not stay current.
	e.src.unsupported["1-"+KeyFirmware] = true
	e.once()
	if h, _, _ := e.fwHost("web1"); h.Status != store.FirmwareHostGap {
		t.Errorf("web1 after the item failed: %+v", h)
	}
	pg, _ := e.st.ListFirmware(context.Background(), store.AllScope, store.FirmwareFilter{Host: "web1"}, store.FirmwareSort{}, store.CryptoPage{})
	if pg.Total != 0 {
		t.Errorf("stale data of web1 listed as current: %d", pg.Total)
	}
}

func TestFirmwareItemOffByDefault(t *testing.T) {
	e := fwEnv(t, nil)
	e.c.Firmware = false
	e.src.values["1-"+KeyFirmware] = firmwareValue(e.now, "1")
	e.once()
	if _, _, ok := e.fwHost("web1"); ok {
		t.Error("with [firmware] off the item must not be read")
	}
}
