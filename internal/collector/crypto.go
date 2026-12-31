package collector

import (
	"context"
	"errors"
	"time"

	"patchsight/internal/cryptoscan"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// DefaultCryptoMaxAge is the age limit of a host's crypto scan when none is set (config default).
const DefaultCryptoMaxAge = 72 * time.Hour

// cryptoItem is what Zabbix holds for patchsight.crypto.host on one host.
type cryptoItem struct {
	present     bool // the item exists on the host
	unsupported bool // the last agent run failed
	ok          bool // a history value exists
	val         string
	clock       time.Time
	readErr     error
}

// readCryptoItem reads the newest value of the crypto item of one host.
func (c *Collector) readCryptoItem(it zabbix.Item, latest func(zabbix.Item) (string, time.Time, bool, error)) cryptoItem {
	r := cryptoItem{present: true, unsupported: it.State == "1"}
	if r.unsupported {
		return r // an unsupported item keeps its old history value: it must not count as current
	}
	r.val, r.clock, r.ok, r.readErr = latest(it)
	return r
}

// ingestCrypto stores the crypto scans of the hosts in names (the inventoried hosts) in the crypto
// inventory. A host without a usable scan (no item, item unsupported or unreadable, scan too old or
// dated in the future) is UNKNOWN there, never clean: it counts as not covered. A scan that is
// already stored is not written again. An error here is logged; it never fails the refresh.
func (c *Collector) ingestCrypto(ctx context.Context, names []string, res map[string]cryptoItem) {
	st := c.Store
	maxAge := c.CryptoMaxAge
	if maxAge <= 0 {
		maxAge = DefaultCryptoMaxAge
	}
	now := c.clock()
	known, err := st.CryptoAgentProbeTimes(ctx)
	if err != nil {
		c.Log.Error("crypto inventory: read stored scans", "err", err)
		return
	}
	gaps := map[string]store.CryptoAgentGap{}
	endpoints, written := 0, 0
	for _, name := range names {
		it := res[name]
		reason := c.cryptoGapReason(name, it)
		var scan inventory.CryptoScan
		if reason == "" {
			var err error
			scan, err = inventory.ParseCrypto(it.val)
			if err != nil {
				reason = c.cryptoParseReason(name, it.val, err)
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
			// A host that never sent the item stays "not probed yet" (no row); the others get a row.
			gaps[name] = store.CryptoAgentGap{Reason: reason, Create: it.present}
			continue
		}
		if last, ok := known[name]; ok && last >= store.CryptoTimeString(scan.GeneratedAt) {
			continue // this scan is stored already
		}
		p := cryptoscan.AgentProbe(name, scan.GeneratedAt, scan)
		if err := st.RecordCryptoProbe(ctx, p); err != nil {
			c.Log.Error("crypto inventory: store scan", "host", name, "err", err)
			continue
		}
		written++
		endpoints += len(p.Endpoints)
	}
	changed, err := st.RecordCryptoAgentGaps(ctx, gaps, now)
	if err != nil {
		c.Log.Error("crypto inventory: record hosts without data", "err", err)
	}
	keep := make(map[string]bool, len(names))
	for _, n := range names {
		keep[n] = true
	}
	if err := st.PruneCryptoOwners(ctx, store.CryptoOwnerHost, keep); err != nil {
		c.Log.Error("crypto inventory: prune", "err", err)
	}
	if written == 0 && changed == 0 {
		return
	}
	if err := st.RefreshCryptoRollup(ctx); err != nil {
		c.Log.Error("crypto inventory: rollup", "err", err)
	}
	_ = st.PruneCryptoClosed(ctx, now.AddDate(0, 0, -180))
	_ = st.RecordCryptoRun(ctx, now, c.clock(), len(names), endpoints, "")
	c.Log.Info("crypto inventory from the Zabbix agent", "hosts", len(names), "scans_stored", written, "hosts_without_data", len(gaps))
}

// cryptoGapReason says why the item of a host cannot be used ("" = a value is there to parse).
func (c *Collector) cryptoGapReason(host string, it cryptoItem) string {
	return c.itemGapReason("crypto", KeyCrypto, "scan timer", host, it)
}

// itemGapReason is the shared text for an agent item (what = "crypto", "firmware") that has no usable value.
func (c *Collector) itemGapReason(what, key, install, host string, it cryptoItem) string {
	switch {
	case !it.present:
		return "the host sends no " + what + " item (" + key + "): link the template and install the " + install
	case it.unsupported:
		return "the " + what + " item is unsupported on the host (the agent script failed)"
	case it.readErr != nil:
		c.Log.Warn(what+" item not readable", "host", host, "err", it.readErr)
		return "the " + what + " item could not be read from Zabbix"
	case !it.ok:
		return "the " + what + " item has no value yet"
	case it.clock.IsZero():
		return "the " + what + " item value has no usable timestamp"
	}
	return ""
}

// cryptoParseReason maps a parse error to a fixed text. The value itself is never logged or shown.
func (c *Collector) cryptoParseReason(host, val string, err error) string {
	return c.itemParseReason("crypto", host, val, err, inventory.ErrCryptoFormat)
}

// itemParseReason maps a parse error of an agent item to a fixed text. The value itself is never logged or shown.
func (c *Collector) itemParseReason(what, host, val string, err, errFormat error) string {
	switch {
	case errors.Is(err, inventory.ErrTruncated) || errors.Is(err, inventory.ErrTooLarge):
		c.Log.Warn(what+" item probably truncated, host treated as not covered", "host", host, "bytes", len(val))
		return "the " + what + " item is too large (cut by the Zabbix text limit)"
	case errors.Is(err, errFormat):
		c.Log.Warn(what+" item has an unknown format version, host treated as not covered", "host", host)
		return "the " + what + " item has a format version PatchSight does not know"
	}
	if script, status, ok := inventory.AgentFailure(val); ok && errors.Is(err, inventory.ErrBadHeader) {
		c.Log.Warn("agent script failed on the host, "+what+" treated as not covered", "host", host, "script", script, "exit_status", status)
		return "the agent script of the " + what + " item failed on the host (no scan file, or older than 3 days)"
	}
	c.Log.Warn(what+" item unreadable, host treated as not covered", "host", host, "err", err)
	return "the " + what + " item is unreadable"
}
