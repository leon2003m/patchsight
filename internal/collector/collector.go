// Package collector pulls inventory items from Zabbix, parses them with the
// strict parsers and stores the snapshot.
package collector

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// Item keys from docs/ZABBIX-KEYS.md.
const (
	KeyDpkg       = "patchsight.dpkg"
	KeyUpgradable = "patchsight.apt.upgradable"
	KeyReboot     = "patchsight.reboot.required"
	KeyDocker     = "patchsight.docker.containers"
	KeyOS         = "system.sw.os.get"
	// KeyVirt is the container type of the host (systemd-detect-virt -c, or "none").
	KeyVirt = "patchsight.virt.container"
	// KeyVirtMachine is the machine type of the host (systemd-detect-virt -v: a VM type, or "none" = physical).
	KeyVirtMachine = "patchsight.virt.machine"

	KeyOrigin         = "patchsight.dpkg.origin"
	KeyUnmanagedFiles = "patchsight.unmanaged.files"
	KeyUnmanagedProcs = "patchsight.unmanaged.procs"
	KeyLang           = "patchsight.lang"
)

// Item key prefixes. The collector asks for both key sets: a host is read from patchsight.*
// when it reports there and from the old patchwarden.* keys otherwise.
const (
	keyPrefix    = "patchsight."
	legacyPrefix = "patchwarden." // legacy name, remove after migration
)

// legacyKey is the old name of an item key; keys outside the PatchSight prefix (the OS item) have none.
func legacyKey(k string) (string, bool) {
	if rest, ok := strings.CutPrefix(k, keyPrefix); ok {
		return legacyPrefix + rest, true
	}
	return "", false
}

// baseKey maps a legacy key to its patchsight.* name; other keys are returned unchanged.
func baseKey(k string) string {
	if rest, ok := strings.CutPrefix(k, legacyPrefix); ok {
		return keyPrefix + rest
	}
	return k
}

// MaxLangAge is how old the host's Python/npm list (its own generated-at
// timestamp) may be. The host regenerates it nightly; older means the timer or
// the item is broken, and the state is unknown rather than stale data.
const MaxLangAge = 72 * time.Hour

// MaxItemAge is how old the newest Zabbix value of a checked item may be; see
// store.MaxItemAge (the status API and the UI apply the same limit at read time).
const MaxItemAge = store.MaxItemAge

// futureTolerance is how far ahead of our clock a value may be dated.
const futureTolerance = store.FutureTolerance

// Coverage items: an unsupported item (the last agent run failed) keeps its
// old history value in Zabbix, which must not be shown as current. These are
// treated as unknown instead. The reboot flag and the OS release are in the
// list: a stale reboot value would mark the running kernel as not booted.
var coverageKeys = []string{KeyOrigin, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyLang, KeyDocker, KeyReboot, KeyOS}

const maxHostName = 128

var hostNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

var zabbixIDRe = regexp.MustCompile(`^[0-9]{1,20}$`)

// SafeHostName derives a PatchSight host name from a Zabbix technical name.
// A valid name is returned unchanged. Otherwise every character outside
// [A-Za-z0-9._-] becomes "-", runs of "-" collapse, leading characters that
// are not a letter or digit are dropped and the result is cut to the length
// limit. An empty result becomes "zabbix-<id>". The id must be digits.
func SafeHostName(zname, id string) string {
	if hostNameRe.MatchString(zname) {
		return zname
	}
	var b strings.Builder
	for _, r := range zname {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
		default: // '-' and everything else
			if !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	out := strings.TrimLeft(b.String(), "-._")
	if len(out) > maxHostName {
		out = out[:maxHostName]
	}
	if out == "" {
		return "zabbix-" + id
	}
	return out
}

// withSuffix appends suffix to name, cutting name so the result stays within the limit.
func withSuffix(name, suffix string) string {
	if len(name)+len(suffix) > maxHostName {
		name = name[:maxHostName-len(suffix)]
	}
	return name + suffix
}

type namedHost struct {
	Host zabbix.Host // Host.Name is the Zabbix technical name
	Name string      // the PatchSight host name
}

// assignNames gives every host its PatchSight name (SafeHostName). A derived
// name that equals a valid name or another derived name gets "-z<id>"
// appended; the result does not depend on the order of hosts. skipped lists
// the ids of hosts that cannot be named (no usable id, or a name that still
// collides after both steps): these are not collected.
func assignNames(hosts []zabbix.Host) (out []namedHost, skipped []string) {
	taken := map[string]bool{}
	derived := map[string]int{}
	var todo []zabbix.Host
	for _, h := range hosts {
		if !zabbixIDRe.MatchString(h.ID) {
			skipped = append(skipped, h.ID)
			continue
		}
		if hostNameRe.MatchString(h.Name) {
			if taken[h.Name] { // technical names are unique in Zabbix; never merge two hosts
				skipped = append(skipped, h.ID)
				continue
			}
			taken[h.Name] = true
			out = append(out, namedHost{h, h.Name})
			continue
		}
		derived[SafeHostName(h.Name, h.ID)]++
		todo = append(todo, h)
	}
	slices.SortFunc(todo, func(a, b zabbix.Host) int { // fixed order for the fallbacks
		if c := cmp.Compare(len(a.ID), len(b.ID)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	for _, h := range todo {
		n := SafeHostName(h.Name, h.ID)
		if taken[n] || derived[n] > 1 {
			n = withSuffix(n, "-z"+h.ID)
		}
		if taken[n] {
			n = "zabbix-" + h.ID
		}
		if taken[n] || !hostNameRe.MatchString(n) {
			skipped = append(skipped, h.ID)
			continue
		}
		taken[n] = true
		out = append(out, namedHost{h, n})
	}
	return out, skipped
}

// Source is what the collector needs from the Zabbix client.
type Source interface {
	Hosts(ctx context.Context) ([]zabbix.Host, error)
	Items(ctx context.Context, hostIDs, keys []string) ([]zabbix.Item, error)
	LatestValue(ctx context.Context, it zabbix.Item) (string, time.Time, bool, error)
}

// TenantRule is one tenant for the assignment of hosts: a host belongs to it
// when one of its Zabbix groups is in HostGroups.
type TenantRule struct {
	ID         string
	HostGroups []string
}

// DefaultTenant is the id of the implicit tenant used when no rule is set.
const DefaultTenant = "default"

// AssignTenant returns the tenant of a host with the given Zabbix groups.
// With no rules every host belongs to the implicit "default" tenant. Exactly
// one matching rule: its id. Otherwise id is "" and matches lists every
// matching tenant id (empty = unassigned, several = ambiguous).
func AssignTenant(groups []string, rules []TenantRule) (id string, matches []string) {
	if len(rules) == 0 {
		return DefaultTenant, nil
	}
	for _, r := range rules {
		if inGroups(groups, r.HostGroups) {
			matches = append(matches, r.ID)
		}
	}
	if len(matches) == 1 {
		return matches[0], matches
	}
	return "", matches
}

// Collector refreshes the stored inventory.
type Collector struct {
	Src        Source
	Store      *store.Store
	HostGroups []string // empty = all hosts
	// ExcludeHostGroups: a host in one of these groups is skipped completely (zabbix.exclude_host_groups).
	ExcludeHostGroups []string
	// Tenants assign hosts of the collected scope to tenants on every refresh;
	// empty = the implicit "default" tenant takes every host. A host that
	// matches no tenant or several is still collected and scanned.
	Tenants []TenantRule
	// Images decides which containers may be scanned; nil = none.
	Images *images.Policy
	Log    *slog.Logger
	now    func() time.Time // tests; nil = time.Now
}

// Run refreshes immediately and then every interval until ctx is done.
func (c *Collector) Run(ctx context.Context, interval time.Duration) {
	for {
		if err := c.Once(ctx); err != nil {
			c.Log.Error("inventory refresh failed; keeping previous snapshot", "err", err) // not shown by the API or the UI
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// A refresh that returns no hosts at all is never believed: the snapshot is
// kept and the refresh counts as failed (reason zero_hosts), also on the first
// start with an empty database. A lost token or a wrong host group must raise
// the alarm instead of looking like an empty, clean inventory. An operator who
// really removed every host has to reset the database on purpose.

// errZeroHosts marks the guarded zero-host refresh.
var errZeroHosts = errors.New("zabbix returned no hosts; keeping the previous inventory")

// errStore marks a failure to store the snapshot.
var errStore = errors.New("store snapshot")

// Once performs one refresh and records its outcome (a fixed reason code,
// never error text). On any error the old snapshot is kept.
func (c *Collector) Once(ctx context.Context) error {
	err := c.refresh(ctx)
	defer c.Store.Checkpoint(ctx) // fold the cycle's WAL back (non-blocking)
	reason := ""
	switch {
	case err == nil:
	case errors.Is(err, errZeroHosts):
		reason = store.ReasonZeroHosts
	case errors.Is(err, errStore):
		reason = store.ReasonStore
	default:
		reason = store.ReasonZabbix
	}
	// A cancelled context is a shutdown, not a failed refresh.
	if ctx.Err() == nil {
		if rerr := c.Store.RecordRefresh(ctx, reason); rerr != nil {
			c.Log.Error("record refresh state", "err", rerr)
		}
	}
	return err
}

func (c *Collector) refresh(ctx context.Context) error {
	hosts, err := c.Src.Hosts(ctx)
	if err != nil {
		return err
	}
	var inScope []zabbix.Host
	for _, h := range hosts {
		if len(c.HostGroups) > 0 && !inGroups(h.Groups, c.HostGroups) {
			continue
		}
		if inGroups(h.Groups, c.ExcludeHostGroups) {
			continue
		}
		inScope = append(inScope, h)
	}
	named, skipped := assignNames(inScope)
	for _, id := range skipped {
		// Only a host without a usable Zabbix id, or one whose name still collides
		// after every fallback, lands here; the status API counts it.
		c.Log.Warn("host could not be taken and is NOT scanned", "zabbix_id", id)
	}
	var keep []zabbix.Host
	var ids []string
	zabbixName := map[string]string{} // host id -> technical name, only where it differs from the host name
	for _, n := range named {
		if n.Name != n.Host.Name {
			zabbixName[n.Host.ID] = n.Host.Name
			c.Log.Info("host name derived from the Zabbix technical name", "host", n.Name, "zabbix_id", n.Host.ID)
		}
		h := n.Host
		h.Name = n.Name
		keep = append(keep, h)
		ids = append(ids, h.ID)
	}
	if err := c.Store.RecordSkippedHosts(ctx, skipped); err != nil {
		c.Log.Error("record skipped hosts", "err", err)
	}
	if len(keep) == 0 {
		return errZeroHosts
	}
	snaps := map[string]*store.HostSnapshot{}
	for _, h := range keep {
		tenant, matches := AssignTenant(h.Groups, c.Tenants)
		switch {
		case tenant == "" && len(matches) > 1:
			c.Log.Warn("host matches more than one tenant; it is scanned but belongs to no tenant", "host", h.Name, "tenants", matches)
		case tenant == "":
			c.Log.Warn("host matches no tenant; it is scanned but belongs to no tenant", "host", h.Name)
		}
		snaps[h.ID] = &store.HostSnapshot{Name: h.Name, ZabbixID: h.ID, ZabbixName: zabbixName[h.ID],
			TenantID: tenant, Ambiguous: len(matches) > 1, SourceID: "default"}
		for _, a := range h.IPs {
			snaps[h.ID].IPs = append(snaps[h.ID].IPs, a.String())
		}
	}
	var uninv []store.UninvHost
	if len(ids) > 0 {
		want := []string{KeyDpkg, KeyUpgradable, KeyReboot, KeyVirt, KeyVirtMachine, KeyDocker, KeyOS, KeyOrigin, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyLang}
		for _, k := range slices.Clone(want) {
			if lk, ok := legacyKey(k); ok {
				want = append(want, lk)
			}
		}
		items, err := c.Src.Items(ctx, ids, want)
		if err != nil {
			return err
		}
		// A host with none of PatchSight's own items (patchsight.* or the old patchwarden.*) is
		// "not inventoried": a web-check host, an SNMP device, or a machine whose template is not
		// linked. It leaves the inventory (no KPI, no coverage count) but is stored in its own
		// list so the gap stays visible. The OS item is not PatchSight's. No host with an item at
		// all means the item read itself is suspect (token rights): then nothing is split off and
		// every host stays in the inventory as unknown, as before.
		hasItem := map[string]bool{}
		for _, it := range items {
			if strings.HasPrefix(baseKey(it.Key), keyPrefix) {
				hasItem[it.HostID] = true
			}
		}
		if len(hasItem) > 0 {
			keep = slices.DeleteFunc(keep, func(h zabbix.Host) bool {
				if hasItem[h.ID] {
					return false
				}
				s := snaps[h.ID]
				uninv = append(uninv, store.UninvHost{Name: s.Name, ZabbixID: s.ZabbixID, ZabbixName: s.ZabbixName, TenantID: s.TenantID, IPs: s.IPs})
				delete(snaps, h.ID)
				c.Log.Info("host has no PatchSight items, listed apart from the inventory", "host", s.Name)
				return true
			})
		}
		type fetched struct {
			val   string
			clock time.Time
			ok    bool
		}
		memo := map[string]fetched{}
		latest := func(it zabbix.Item) (string, time.Time, bool, error) {
			if f, seen := memo[it.ID]; seen {
				return f.val, f.clock, f.ok, nil
			}
			val, clock, ok, err := c.Src.LatestValue(ctx, it)
			if err == nil {
				memo[it.ID] = fetched{val, clock, ok}
			}
			return val, clock, ok, err
		}
		// One item per host and logical key. patchsight.* wins when it reports (a value, or
		// unsupported); the old patchwarden.* item is used when the new one is absent or has no
		// value yet. A host with both keys therefore prefers the new one.
		type slot struct{ cur, legacy *zabbix.Item }
		slots := map[string]map[string]*slot{} // host id -> patchsight.* key -> candidates
		var order []*slot
		for i := range items {
			it := &items[i]
			if snaps[it.HostID] == nil {
				continue
			}
			if slots[it.HostID] == nil {
				slots[it.HostID] = map[string]*slot{}
			}
			b := baseKey(it.Key)
			sl := slots[it.HostID][b]
			if sl == nil {
				sl = &slot{}
				slots[it.HostID][b] = sl
				order = append(order, sl)
			}
			if it.Key == b {
				sl.cur = it
			} else {
				sl.legacy = it
			}
		}
		var selected []zabbix.Item
		for _, sl := range order {
			pick := sl.cur
			if pick == nil {
				pick = sl.legacy
			} else if sl.legacy != nil && pick.State != "1" {
				_, _, ok, err := latest(*pick)
				if err != nil {
					return err
				}
				if !ok {
					if _, _, lok, err := latest(*sl.legacy); err != nil {
						return err
					} else if lok || sl.legacy.State == "1" {
						pick = sl.legacy
					}
				}
			}
			selected = append(selected, *pick)
		}
		got := map[string]map[string]bool{}    // host id -> checked key (patchsight.* name) -> a value was seen
		used := map[string]map[string]string{} // host id -> checked key -> the key the host actually reports
		for _, it := range selected {
			snap := snaps[it.HostID]
			if got[it.HostID] == nil {
				got[it.HostID], used[it.HostID] = map[string]bool{}, map[string]string{}
			}
			base := baseKey(it.Key)
			used[it.HostID][base] = it.Key
			checked := base == KeyDpkg || base == KeyUpgradable || slices.Contains(coverageKeys, base)
			unsupported := it.State == "1"
			if unsupported && slices.Contains(coverageKeys, base) {
				// The old history value must not be shown as current.
				c.markStale(snap, it.Key, "item unsupported")
				got[it.HostID][base] = true
				continue
			}
			if unsupported && (base == KeyVirt || base == KeyVirtMachine) {
				// An unsupported item keeps its old history value: unknown, not a container.
				c.Log.Warn("virt item unsupported, type unknown", "host", snap.Name, "key", it.Key)
				continue
			}
			val, clock, ok, err := latest(it)
			if err != nil {
				return err
			}
			if !ok {
				if unsupported && checked {
					c.markStale(snap, it.Key, "item unsupported")
					got[it.HostID][base] = true
				}
				continue
			}
			got[it.HostID][base] = true
			stale := false
			if checked {
				switch age := c.clock().Sub(clock); {
				case unsupported:
					stale = true
					c.markStale(snap, it.Key, "item unsupported")
				case clock.IsZero():
					stale = true
					c.markStale(snap, it.Key, "value has no usable timestamp")
				case age > MaxItemAge:
					stale = true
					c.markStale(snap, it.Key, "value older than limit", "clock", clock, "limit", MaxItemAge)
				case age < -futureTolerance:
					stale = true
					c.markStale(snap, it.Key, "value dated in the future", "clock", clock)
				}
			}
			if base == KeyVirt || base == KeyVirtMachine {
				// Only a fresh value may set a container type: it downgrades
				// kernel findings, so an old one ("lxc" of a rebuilt VM) is unknown.
				// The machine type follows the same rule (an old "kvm" of a host moved to hardware).
				age := c.clock().Sub(clock)
				if clock.IsZero() || age > MaxItemAge || age < -futureTolerance {
					c.Log.Warn("virt value stale or without usable timestamp, type unknown",
						"host", snap.Name, "key", it.Key, "clock", clock, "limit", MaxItemAge)
					continue
				}
			}
			// A stale package list is still applied: a finding that was known
			// stays visible, only the coverage turns unknown. Everything else
			// stale is not used as current data.
			if stale && base != KeyDpkg {
				continue
			}
			c.apply(snap, base, it.Key, val)
			switch {
			case base == KeyDpkg:
				snap.PackagesAt = clock
			case checked:
				if snap.ItemClocks == nil {
					snap.ItemClocks = map[string]time.Time{}
				}
				snap.ItemClocks[it.Key] = clock
			}
		}
		// A package item that is missing or has no value on a host that is
		// otherwise collected. Coverage items need no entry here: without a
		// value their source state is already unknown. A host without any
		// item (no agent, template not linked) is also already unknown.
		for _, h := range keep {
			if len(got[h.ID]) == 0 {
				continue
			}
			for _, k := range []string{KeyDpkg, KeyUpgradable} {
				if !got[h.ID][k] {
					name := used[h.ID][k] // the key the host reports; the new name when it has none
					if name == "" {
						name = k
					}
					c.markStale(snaps[h.ID], name, "item missing or without value")
				}
			}
		}
	}
	out := make([]store.HostSnapshot, 0, len(keep))
	for _, h := range keep {
		out = append(out, *snaps[h.ID])
	}
	if err := c.Store.ReplaceSnapshot(ctx, out); err != nil {
		return errors.Join(errStore, err)
	}
	if err := c.Store.ReplaceUninventoried(ctx, uninv); err != nil {
		return errors.Join(errStore, err)
	}
	return nil
}

// apply parses one item value into the snapshot. key is the patchsight.* name that selects the
// parser, used the key the host actually reports (the old patchwarden.* name on hosts that have
// not been migrated); the latter is what stale/truncated reporting names. A rejected item (bad header,
// too large) leaves that part of the snapshot empty and is logged.
func (c *Collector) apply(s *store.HostSnapshot, key, used, val string) {
	var err error
	switch key {
	case KeyDpkg:
		var r inventory.Result[inventory.Package]
		if r, err = inventory.ParseDpkg(val); err == nil {
			s.Packages, s.Rejected = r.Items, s.Rejected+r.Rejected
			// The valid rows are scanned. But a dropped line is an installed
			// package that is never scanned, and a list with a header and no
			// rows is no real Debian/Ubuntu host: both make the item
			// incomplete, not clean.
			if r.Rejected > 0 || len(r.Items) == 0 {
				c.Log.Warn("package list incomplete or empty, treated as not covered", "host", s.Name, "key", used,
					"rejected_lines", r.Rejected, "packages", len(r.Items))
				s.Truncated = appendOnce(s.Truncated, used)
			}
		}
	case KeyUpgradable:
		var r inventory.Result[inventory.Upgradable]
		if r, err = inventory.ParseUpgradable(val); err == nil {
			s.Upgradable, s.Rejected = r.Items, s.Rejected+r.Rejected
		}
	case KeyDocker:
		var r inventory.Result[inventory.Container]
		if r, err = inventory.ParseDocker(val); err == nil {
			for i := range r.Items {
				ct := &r.Items[i]
				ct.ScanRef, ct.SkipReason = c.Images.Classify(ct.ImageRef, ct.ImageDigest)
			}
			s.Containers, s.ContainersKnown, s.Rejected = r.Items, true, s.Rejected+r.Rejected
			if r.Rejected > 0 {
				// A container line that cannot be read is a container that is
				// never listed and never scanned: not "none found".
				c.Log.Warn("container list has unreadable lines, treated as not covered", "host", s.Name, "key", used, "rejected_lines", r.Rejected)
				s.Truncated = appendOnce(s.Truncated, used)
			}
		}
	case KeyOrigin:
		var o inventory.Origins
		if o, err = inventory.ParseDpkgOrigin(val); err == nil {
			s.Origin, s.Rejected = &o, s.Rejected+o.Rejected
		}
	case KeyUnmanagedFiles:
		var r inventory.Result[string]
		if r, err = inventory.ParseUnmanagedFiles(val); err == nil {
			s.Files, s.Rejected = &r, s.Rejected+r.Rejected
			if r.Truncated { // the host cut its list: shown, but not fully covered
				s.Truncated = appendOnce(s.Truncated, used)
			}
		}
	case KeyUnmanagedProcs:
		var r inventory.Result[string]
		if r, err = inventory.ParseUnmanagedProcs(val); err == nil {
			s.Procs, s.Rejected = &r, s.Rejected+r.Rejected
			if r.Truncated {
				s.Truncated = appendOnce(s.Truncated, used)
			}
		}
	case KeyLang:
		var l inventory.LangScan
		if l, err = inventory.ParseLang(val); err == nil {
			s.Rejected += l.Rejected
			if l.Rejected > 0 {
				// A row that cannot be read is a package that is never matched: not "none found".
				c.Log.Warn("lang list has unreadable rows, treated as not covered", "host", s.Name, "key", used, "rejected_lines", l.Rejected)
				s.Truncated = appendOnce(s.Truncated, used)
			}
			if age := c.clock().Sub(l.GeneratedAt); age > MaxLangAge || age < -time.Hour {
				// Unknown, not "none": the host's list is too old (or from the future).
				c.Log.Warn("lang inventory outdated, treated as unknown", "host", s.Name, "generated_at", l.GeneratedAt)
			} else {
				s.Lang = &l
			}
		}
	case KeyOS:
		s.OS, err = inventory.ParseOS(val)
	case KeyVirt:
		var v string
		if v, err = inventory.ParseVirtContainer(val); err == nil {
			s.VirtContainer = v
		}
	case KeyVirtMachine:
		var v string
		if v, err = inventory.ParseVirtMachine(val); err == nil {
			s.VirtMachine = v
		}
	case KeyReboot:
		var b bool
		if b, err = inventory.ParseReboot(val); err == nil {
			s.RebootRequired = &b
		}
	}
	switch {
	case errors.Is(err, inventory.ErrTruncated) || errors.Is(err, inventory.ErrTooLarge):
		// The value was probably cut by the Zabbix text limit. Whatever this
		// item carries is unknown, not clean: it is listed on the host and
		// turns its coverage state to unknown.
		c.Log.Warn("item value probably truncated, treated as not covered", "host", s.Name, "key", used, "bytes", len(val), "limit", inventory.TruncatedAtBytes)
		s.Truncated = appendOnce(s.Truncated, used)
		s.Rejected++
	case errors.Is(err, inventory.ErrBadEncoding) || errors.Is(err, inventory.ErrBadHeader):
		// A damaged compressed value, an empty one or one without the
		// "#pw-v1" header: never an empty clean list. Handled like a cut
		// value. The value itself is not logged. A failure message of
		// pw-compress.sh (the script failed on the host) gets its own line,
		// so it is not mistaken for a header format problem.
		if script, status, ok := inventory.AgentFailure(val); ok && errors.Is(err, inventory.ErrBadHeader) {
			c.Log.Warn("agent script failed on the host, treated as not covered (its stderr is the item value in Zabbix)", "host", s.Name, "key", used, "script", script, "exit_status", status)
		} else {
			c.Log.Warn("item value unreadable, treated as not covered", "host", s.Name, "key", used, "bytes", len(val), "err", err)
		}
		s.Truncated = appendOnce(s.Truncated, used)
		s.Rejected++
	case err != nil && (key == KeyDpkg || key == KeyUpgradable):
		// Any other error (too many rows, ...) also leaves the package list
		// empty: that is not "no packages" and not clean.
		c.Log.Warn("package item rejected, treated as not covered", "host", s.Name, "key", used, "bytes", len(val), "err", err)
		s.Truncated = appendOnce(s.Truncated, used)
		s.Rejected++
	case err != nil:
		// Coverage items, the OS and the reboot flag: the snapshot field stays
		// nil, which the store reads as "unknown" (never as none found).
		c.Log.Warn("item rejected", "host", s.Name, "key", used, "err", err)
		s.Rejected++
	}
}

func appendOnce(list []string, key string) []string {
	if slices.Contains(list, key) {
		return list
	}
	return append(list, key)
}

// markStale records a stale checked item on the host and logs one warning.
func (c *Collector) markStale(s *store.HostSnapshot, key, why string, extra ...any) {
	if slices.Contains(s.Stale, key) {
		return
	}
	s.Stale = append(s.Stale, key)
	c.Log.Warn("inventory item stale, host not fully covered", append([]any{"host", s.Name, "key", key, "reason", why}, extra...)...)
}

func (c *Collector) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func inGroups(have, want []string) bool {
	return slices.ContainsFunc(have, func(g string) bool { return slices.Contains(want, g) })
}
