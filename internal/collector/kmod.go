package collector

import (
	"context"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// DefaultKmodMaxAge is the age limit of a host's kernel module list when none is set (config default).
const DefaultKmodMaxAge = 48 * time.Hour

// ingestKmod stores the kernel module lists of the hosts in names (the inventoried hosts). A host
// without a usable list (no item, item unsupported or unreadable, list too old or dated in the future)
// has no current data: it counts as not covered, never as clean. A list that is stored already is not
// written again. An error here is logged; it never fails the refresh.
func (c *Collector) ingestKmod(ctx context.Context, names []string, res map[string]cryptoItem) {
	st := c.Store
	maxAge := c.KmodMaxAge
	if maxAge <= 0 {
		maxAge = DefaultKmodMaxAge
	}
	now := c.clock()
	known, err := st.KmodScanTimes(ctx)
	if err != nil {
		c.Log.Error("kernel modules: read stored lists", "err", err)
		return
	}
	gaps := map[string]string{}
	written := 0
	for _, name := range names {
		it := res[name]
		reason := c.itemGapReason("kmod", KeyKmod, "template item and helper script (pw-kmod.sh)", name, it)
		var scan inventory.KmodScan
		if reason == "" {
			var err error
			scan, err = inventory.ParseKmod(it.val)
			if err != nil {
				reason = c.itemParseReason("kmod", name, it.val, err, inventory.ErrKmodFormat)
			}
		}
		if reason == "" {
			switch age := now.Sub(scan.GeneratedAt); {
			case age > maxAge:
				reason = "the list on the host is older than the limit (" + maxAge.String() + ")"
			case age < -time.Hour:
				reason = "the list on the host is dated in the future"
			}
		}
		if reason != "" {
			// A host that never sent the item and has no stored data gets no row.
			if _, had := known[name]; had || it.present {
				gaps[name] = reason
			}
			continue
		}
		if last, ok := known[name]; ok && last >= store.KmodTimeString(scan.GeneratedAt) {
			continue
		}
		if err := st.RecordKmodScan(ctx, name, scan, now); err != nil {
			c.Log.Error("kernel modules: store list", "host", name, "err", err)
			continue
		}
		written++
	}
	changed, err := st.RecordKmodGaps(ctx, gaps, now)
	if err != nil {
		c.Log.Error("kernel modules: record hosts without data", "err", err)
	}
	keep := make(map[string]bool, len(names))
	for _, n := range names {
		keep[n] = true
	}
	if err := st.PruneKmodHosts(ctx, keep); err != nil {
		c.Log.Error("kernel modules: prune", "err", err)
	}
	if written == 0 && changed == 0 {
		return
	}
	c.Log.Info("kernel modules from the Zabbix agent", "hosts", len(names), "lists_stored", written, "hosts_without_data", len(gaps))
}
