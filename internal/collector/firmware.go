package collector

import (
	"context"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// DefaultFirmwareMaxAge is the age limit of a host's firmware scan when none is set (config default).
const DefaultFirmwareMaxAge = 72 * time.Hour

// ingestFirmware stores the firmware scans of the hosts in names (the inventoried hosts). A host
// without a usable scan (no item, item unsupported or unreadable, scan too old or dated in the
// future) has no current data: it counts as not covered, never as up to date. A scan that is
// already stored is not written again. An error here is logged; it never fails the refresh.
func (c *Collector) ingestFirmware(ctx context.Context, names []string, res map[string]cryptoItem) {
	st := c.Store
	maxAge := c.FirmwareMaxAge
	if maxAge <= 0 {
		maxAge = DefaultFirmwareMaxAge
	}
	now := c.clock()
	known, err := st.FirmwareScanTimes(ctx)
	if err != nil {
		c.Log.Error("firmware inventory: read stored scans", "err", err)
		return
	}
	gaps := map[string]string{}
	written, changes := 0, 0
	for _, name := range names {
		it := res[name]
		reason := c.itemGapReason("firmware", KeyFirmware, "scan timer", name, it)
		var scan inventory.FirmwareScan
		if reason == "" {
			var err error
			scan, err = inventory.ParseFirmware(it.val)
			if err != nil {
				reason = c.itemParseReason("firmware", name, it.val, err, inventory.ErrFirmwareFormat)
			}
		}
		if reason == "" {
			switch age := now.Sub(scan.GeneratedAt); {
			case age > maxAge:
				reason = "the scan on the host is older than the limit (" + maxAge.String() + ")"
			case age < -time.Hour:
				reason = "the scan on the host is dated in the future"
			}
		}
		if reason != "" {
			// A host that never sent the item and has no stored data gets no row: it is not covered anyway.
			if _, had := known[name]; had || it.present {
				gaps[name] = reason
			}
			continue
		}
		if last, ok := known[name]; ok && last >= store.FirmwareTimeString(scan.GeneratedAt) {
			continue // this scan is stored already
		}
		n, err := st.RecordFirmwareScan(ctx, name, scan, now)
		if err != nil {
			c.Log.Error("firmware inventory: store scan", "host", name, "err", err)
			continue
		}
		written++
		changes += n
	}
	changed, err := st.RecordFirmwareGaps(ctx, gaps, now)
	if err != nil {
		c.Log.Error("firmware inventory: record hosts without data", "err", err)
	}
	keep := make(map[string]bool, len(names))
	for _, n := range names {
		keep[n] = true
	}
	if err := st.PruneFirmwareHosts(ctx, keep); err != nil {
		c.Log.Error("firmware inventory: prune", "err", err)
	}
	if written == 0 && changed == 0 {
		return
	}
	c.Log.Info("firmware inventory from the Zabbix agent", "hosts", len(names), "scans_stored", written, "history_entries", changes, "hosts_without_data", len(gaps))
}
