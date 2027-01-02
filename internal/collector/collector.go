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

	"patchsight/internal/advisory"
	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/logonce"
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
	// KeyPacman and KeyPacmanUpgradable are the package list and the pending upgrades of an Arch
	// Linux host. They take the place of KeyDpkg and KeyUpgradable on a host whose OS is Arch Linux
	// (see viaPacman in refresh): every later step (stale and truncated lists, clocks) uses the dpkg names.
	KeyPacman           = "patchsight.pacman"
	KeyPacmanUpgradable = "patchsight.pacman.upgradable"
	// KeyApk and KeyApkUpgradable are the package list and the pending upgrades of an Alpine Linux host.
	// They take the place of KeyDpkg and KeyUpgradable like the pacman items (see viaApk in refresh).
	KeyApk           = "patchsight.apk"
	KeyApkUpgradable = "patchsight.apk.upgradable"
	// KeyVirt is the container type of the host (systemd-detect-virt -c, or "none").
	KeyVirt = "patchsight.virt.container"
	// KeyVirtMachine is the machine type of the host (systemd-detect-virt -v: a VM type, or "none" = physical).
	KeyVirtMachine = "patchsight.virt.machine"
	// KeyBundle is the fingerprint of the agent scripts on the host (lab/agent/pw-bundle.sh). A host that does not
	// report the value of this server's bundle is "agent scripts outdated" (internal/agentbundle).
	KeyBundle = "patchsight.agent.bundle"

	KeyOrigin = "patchsight.dpkg.origin"
	// The RPM items of Red Hat family and SUSE hosts (docs/ZABBIX-KEYS.md "rpm"). They take the place of
	// KeyDpkg, KeyUpgradable and KeyOrigin on such a host: everything recorded in the snapshot (stale,
	// truncated, clocks, package time) uses the dpkg names (canonKey), so the store and the pages need
	// no second set of keys.
	KeyRpm            = "patchsight.rpm"
	KeyRpmUpdates     = "patchsight.rpm.updates"
	KeyRpmOrigin      = "patchsight.rpm.origin"
	KeyUnmanagedFiles = "patchsight.unmanaged.files"
	KeyUnmanagedProcs = "patchsight.unmanaged.procs"
	KeyLang           = "patchsight.lang"
	// KeyCrypto is the crypto inventory of the host (JSON, docs/ZABBIX-KEYS.md "crypto"). It goes
	// to the crypto tables (see crypto.go), not into the host snapshot.
	KeyCrypto = "patchsight.crypto.host"
	// KeyFirmware is the firmware inventory of the host (JSON, docs/ZABBIX-KEYS.md "firmware"). It goes
	// to the firmware tables (see firmware.go), not into the host snapshot.
	KeyFirmware = "patchsight.firmware"
	// KeySandboxed is the list of snaps, flatpak applications and AppImage files of the host (docs/ZABBIX-KEYS.md
	// "sandboxed"). It goes into the host snapshot (HostSnapshot.Sandboxed) and is read only with Collector.Sandboxed.
	KeySandboxed = "patchsight.sandboxed"
	// KeyKmod is the kernel module, DKMS and NIC driver list of the host (JSON, docs/ZABBIX-KEYS.md
	// "kmod"). It goes to the kmod tables (see kmod.go), not into the host snapshot.
	KeyKmod = "patchsight.kmod"
	// KeyGit is the list of git checkouts of the host (tab separated, docs/ZABBIX-KEYS.md "git"). It goes to the
	// git_checkouts table (see maingit.go), not into the host snapshot, and is read only with Collector.GitCheckouts.
	KeyGit = "patchsight.git.checkouts"
)

// canonKey maps an RPM item key to the dpkg key it stands for (any other key to itself).
func canonKey(k string) string {
	switch k {
	case KeyRpm:
		return KeyDpkg
	case KeyRpmUpdates:
		return KeyUpgradable
	case KeyRpmOrigin:
		return KeyOrigin
	}
	return k
}

// isRpmKey and isDebKey tell the package manager specific items apart. Which of the two sets a host
// reports is decided by its OS (inventory.OS.PackageFormat); the other set is not read at all (its
// script only says "@absent" there, or the key does not exist on the agent yet).
func isRpmKey(k string) bool    { return k == KeyRpm || k == KeyRpmUpdates || k == KeyRpmOrigin }
func isPacmanKey(k string) bool { return k == KeyPacman || k == KeyPacmanUpgradable }
func isApkKey(k string) bool    { return k == KeyApk || k == KeyApkUpgradable }
func isDebKey(k string) bool    { return k == KeyDpkg || k == KeyUpgradable || k == KeyOrigin }

// pkgSet is the package-manager item set that counts for a host with this OS: "pacman" (Arch Linux),
// "apk" (Alpine Linux), "rpm" (Red Hat family and SUSE) or "dpkg" (Debian, Ubuntu, and any OS PatchSight cannot match).
func pkgSet(o inventory.OS) string {
	switch {
	case o.IsArch():
		return "pacman"
	case o.PackageFormat() == inventory.FormatAPK:
		return "apk"
	case o.PackageFormat() == inventory.FormatRPM:
		return "rpm"
	}
	return "dpkg"
}

// keySet is the item set a package item key belongs to (see pkgSet).
func keySet(k string) string {
	switch {
	case isPacmanKey(k):
		return "pacman"
	case isApkKey(k):
		return "apk"
	case isRpmKey(k):
		return "rpm"
	}
	return "dpkg"
}

// keyPrefix is the prefix of PatchSight's own item keys.
const keyPrefix = "patchsight."

// MaxLangAge is how old the host's Python/npm list (its own generated-at
// timestamp) may be. The host regenerates it nightly; older means the timer or
// the item is broken, and the state is unknown rather than stale data.
const MaxLangAge = store.MaxLangAge

// MaxItemAge is how old the newest Zabbix value of a checked item may be; see
// store.MaxItemAge (the status API and the UI apply the same limit at read time).
const MaxItemAge = store.MaxItemAge

// UnsupportedGrace is how long the last good value of an item that Zabbix now
// marks unsupported (its agent run timed out or failed) is still used as
// current. The hosts sit on storage that stalls for an hour under the nightly
// backup: without the grace, every stall flips the coverage of the host to
// unknown. After the grace the item is stale (coverage unknown) as before. It
// is far below MaxItemAge. The hourly items get it, the OS release too (its
// value has no kernel data, so an old one cannot hide a needed reboot). The
// reboot flag has its own, shorter RebootGrace.
const UnsupportedGrace = 4 * time.Hour

// RebootGrace is the grace of the reboot flag. The item runs every 10 minutes
// with a 30 second timeout: 30 minutes are two missed runs plus the timeouts.
// While the item is unsupported, within the grace an old "1" stays and an old
// "0" becomes unknown (nil). A "0" older than the grace is unknown too when the
// item only stops reporting (a "1" stays until MaxItemAge). Thus
// no kernel build is marked not booted from an old "0" (a kernel installed
// in the gap would be hidden), but the coverage of the host does not change.
const RebootGrace = 30 * time.Minute

// unsupportedGrace is how long the last good value of the checked item base
// is still used while Zabbix marks the item unsupported.
func unsupportedGrace(base string) time.Duration {
	if base == KeyReboot {
		return RebootGrace
	}
	return UnsupportedGrace
}

// futureTolerance is how far ahead of our clock a value may be dated.
const futureTolerance = store.FutureTolerance

// Coverage items: an unsupported item (the last agent run failed) keeps its
// old history value in Zabbix, which must not be shown as current. These are
// treated as unknown instead. The reboot flag and the OS release are in the
// list: a stale reboot value would mark the running kernel as not booted.
var coverageKeys = []string{KeyOrigin, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyLang, KeySandboxed, KeyDocker, KeyReboot, KeyOS}

// bundleValue is the form of the fingerprint that pw-bundle.sh prints (agentbundle.Prefix and a sha256).
var bundleValue = regexp.MustCompile(`^pwb1:[0-9a-f]{64}$`)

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
type Source = zabbix.ItemSource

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
	// CryptoAgent turns on the read of KeyCrypto into the crypto inventory ([crypto] enabled).
	// CryptoMaxAge is how old a scan of a host may be before the host counts as not covered.
	CryptoAgent  bool
	CryptoMaxAge time.Duration
	// Firmware turns on the read of KeyFirmware into the firmware inventory ([firmware] enabled).
	// FirmwareMaxAge is how old a scan of a host may be before the host counts as not covered.
	Firmware       bool
	FirmwareMaxAge time.Duration
	// Sandboxed turns on the read of KeySandboxed into the host snapshot ([sandboxed] enabled). A host without a
	// current valid list is then unknown (not covered), never "none found".
	Sandboxed bool
	// Kmod turns on the read of KeyKmod ([kmod] enabled). KmodMaxAge is how old a list may be.
	Kmod       bool
	KmodMaxAge time.Duration
	// GitCheckouts turns on the read of KeyGit ([mainsoftware] git_checkouts): the git checkouts that are
	// candidates for the main software of a host.
	GitCheckouts bool
	// AppPlugins keeps the plugin rows of the lang item ([app_plugins] enabled). Off: they are dropped.
	AppPlugins bool
	Log        *slog.Logger
	now        func() time.Time // tests; nil = time.Now
	// warned keeps a condition that lasts over many cycles (a host that is off) from warning every cycle.
	warned logonce.Tracker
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
	if err == nil {
		c.warned.EndCycle(c.Log) // conditions that did not return in this cycle are over
	}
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
	named, skipped := assignNames(InScope(hosts, c.HostGroups, c.ExcludeHostGroups))
	for _, id := range skipped {
		// Only a host without a usable Zabbix id, or one whose name still collides
		// after every fallback, lands here; the status API counts it.
		c.Log.Warn("host could not be taken and is NOT scanned", "zabbix_id", id)
	}
	// A parked host is skipped completely, so it leaves the inventory like a disabled one (store/hostpark.go).
	parkedIDs, err := c.Store.ParkedIDs(ctx)
	if err != nil {
		return errors.Join(errStore, err)
	}
	parked := 0
	kept := named[:0]
	for _, n := range named {
		if !parkedIDs[n.Host.ID] {
			kept = append(kept, n)
			continue
		}
		parked++
		tenant, _ := AssignTenant(n.Host.Groups, c.Tenants)
		if err := c.Store.SyncParkedHost(ctx, n.Host.ID, n.Name, tenant); err != nil {
			return errors.Join(errStore, err)
		}
	}
	named = kept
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
		// A token that lost access to every active host can still see a parked one.
		if parked == 0 || len(skipped) > 0 {
			return errZeroHosts
		}
		active, err := c.Store.HasActiveHosts(ctx)
		if err != nil {
			return errors.Join(errStore, err)
		}
		if active {
			return errZeroHosts
		}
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
			SandboxedOn: c.Sandboxed, TenantID: tenant, Ambiguous: len(matches) > 1, SourceID: "default"}
		for _, a := range h.IPs {
			snaps[h.ID].IPs = append(snaps[h.ID].IPs, a.String())
		}
	}
	var uninv []store.UninvHost
	cryptoRes := map[string]cryptoItem{} // host name -> its patchsight.crypto.host item (only with c.CryptoAgent)
	fwRes := map[string]cryptoItem{}     // host name -> its patchsight.firmware item (only with c.Firmware)
	kmodRes := map[string]cryptoItem{}   // host name -> its patchsight.kmod item (only with c.Kmod)
	gitRes := map[string]cryptoItem{}    // host name -> its patchsight.git.checkouts item (only with c.GitCheckouts)
	if len(ids) > 0 {
		want := []string{KeyRpm, KeyRpmUpdates, KeyRpmOrigin, KeyDpkg, KeyUpgradable, KeyPacman, KeyPacmanUpgradable, KeyApk, KeyApkUpgradable, KeyReboot, KeyVirt, KeyVirtMachine, KeyBundle, KeyDocker, KeyOS, KeyOrigin, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyLang}
		if c.CryptoAgent {
			want = append(want, KeyCrypto)
		}
		if c.Firmware {
			want = append(want, KeyFirmware)
		}
		if c.Sandboxed {
			want = append(want, KeySandboxed)
		}
		if c.Kmod {
			want = append(want, KeyKmod)
		}
		if c.GitCheckouts {
			want = append(want, KeyGit)
		}
		items, err := c.Src.Items(ctx, ids, want)
		if err != nil {
			return err
		}
		// A host with none of PatchSight's own items (patchsight.*) is
		// "not inventoried": a web-check host, an SNMP device, or a machine whose template is not
		// linked. It leaves the inventory (no KPI, no coverage count) but is stored in its own
		// list so the gap stays visible. The OS item is not PatchSight's. No host with an item at
		// all means the item read itself is suspect (token rights): then nothing is split off and
		// every host stays in the inventory as unknown, as before.
		hasItem := map[string]bool{}
		for _, it := range items {
			if strings.HasPrefix(it.Key, keyPrefix) {
				hasItem[it.HostID] = true
			}
		}
		if len(hasItem) == 0 {
			// No host has a PatchSight item at all: the hosts stay in the inventory (the item read may be suspect),
			// and each one is marked as "no PatchSight item" (rollout state template-missing).
			for _, h := range keep {
				snaps[h.ID].NoAgentItems = true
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
		var readOK, readFailed int
		var firstReadErr error
		latest := func(it zabbix.Item) (string, time.Time, bool, error) {
			if f, seen := memo[it.ID]; seen {
				return f.val, f.clock, f.ok, nil
			}
			val, clock, ok, err := c.Src.LatestValue(ctx, it)
			if err == nil {
				memo[it.ID] = fetched{val, clock, ok}
				readOK++
			} else {
				readFailed++
				if firstReadErr == nil {
					firstReadErr = err
				}
			}
			return val, clock, ok, err
		}
		var selected []zabbix.Item
		for _, it := range items {
			if snaps[it.HostID] != nil {
				selected = append(selected, it)
			}
		}
		got := map[string]map[string]bool{} // host id -> checked key (patchsight.* name) -> a value was seen
		// process reads one item of a host into its snapshot.
		process := func(it zabbix.Item) (err error) {
			snap := snaps[it.HostID]
			if got[it.HostID] == nil {
				got[it.HostID] = map[string]bool{}
			}
			defer func() {
				err = c.itemReadError(ctx, snap, it, got[it.HostID], err)
			}()
			// The pacman items of an Arch Linux host stand for the dpkg package list and upgradable list.
			viaPacman, viaApk := false, false
			switch it.Key {
			case KeyPacman:
				it.Key, viaPacman = KeyDpkg, true
			case KeyPacmanUpgradable:
				it.Key, viaPacman = KeyUpgradable, true
			case KeyApk:
				it.Key, viaApk = KeyDpkg, true
			case KeyApkUpgradable:
				it.Key, viaApk = KeyUpgradable, true
			}
			base := canonKey(it.Key)
			if base == KeyCrypto {
				cryptoRes[snap.Name] = c.readCryptoItem(it, latest)
				return nil
			}
			if base == KeyFirmware {
				fwRes[snap.Name] = c.readCryptoItem(it, latest)
				return nil
			}
			if base == KeyKmod {
				kmodRes[snap.Name] = c.readCryptoItem(it, latest)
				return nil
			}
			if base == KeyGit {
				gitRes[snap.Name] = c.readCryptoItem(it, latest)
				return nil
			}
			checked := base == KeyDpkg || base == KeyUpgradable || slices.Contains(coverageKeys, base)
			unsupported := it.State == "1"
			graceKept := false // an unsupported item whose last good value is used (see unsupportedGrace)
			if unsupported && checked {
				// A short unsupported spell (agent timeout under storage load) keeps the last good value.
				_, clk, vok, verr := latest(it)
				if verr != nil {
					return verr
				}
				grace := unsupportedGrace(base)
				if age := c.clock().Sub(clk); vok && !clk.IsZero() && age >= -futureTolerance && age <= grace {
					c.Log.Info("item unsupported, last good value still recent: used", "host", snap.Name, "key", it.Key, "clock", clk, "grace", grace)
					unsupported, graceKept = false, true
				}
			}
			if unsupported && slices.Contains(coverageKeys, base) {
				// The old history value must not be shown as current.
				c.markStale(snap, base, "item unsupported")
				got[it.HostID][base] = true
				return nil
			}
			if unsupported && (base == KeyVirt || base == KeyVirtMachine || base == KeyBundle) {
				// An unsupported item keeps its old history value: unknown, not a container.
				c.Log.Warn("virt or bundle item unsupported, value unknown", "host", snap.Name, "key", it.Key)
				return nil
			}
			val, clock, ok, err := latest(it)
			if err != nil {
				return err
			}
			if !ok {
				if unsupported && checked {
					c.markStale(snap, base, "item unsupported")
					got[it.HostID][base] = true
				}
				return nil
			}
			got[it.HostID][base] = true
			stale := false
			if checked {
				switch age := c.clock().Sub(clock); {
				case unsupported:
					stale = true
					c.markStale(snap, base, "item unsupported")
				case clock.IsZero():
					stale = true
					c.markStale(snap, base, "value has no usable timestamp")
				case age > MaxItemAge:
					stale = true
					c.markStale(snap, base, "value older than limit", "clock", clock, "limit", MaxItemAge)
				case age < -futureTolerance:
					stale = true
					c.markStale(snap, base, "value dated in the future", "clock", clock)
				}
			}
			if base == KeyVirt || base == KeyVirtMachine || base == KeyBundle {
				// A bundle value that is old is unknown too (the host then counts as outdated). Only a fresh value may set a container type: it downgrades
				// kernel findings, so an old one ("lxc" of a rebuilt VM) is unknown.
				// The machine type follows the same rule (an old "kvm" of a host moved to hardware).
				age := c.clock().Sub(clock)
				if clock.IsZero() || age > MaxItemAge || age < -futureTolerance {
					c.warned.Warn(c.Log, "virt\x00"+snap.Name+"\x00"+it.Key, "virt value stale or without usable timestamp, type unknown",
						"host", snap.Name, "key", it.Key, "clock", clock, "limit", MaxItemAge)
					return nil
				}
			}
			// A stale package list is still applied: a finding that was known
			// stays visible, only the coverage turns unknown. Everything else
			// stale is not used as current data.
			if stale && base == KeyUnmanagedFiles {
				// The list is not used, but doctor must still see that this host has the root helper switched on,
				// with the time of that report.
				if r, err := inventory.ParseUnmanagedFiles(val); err == nil && r.RootHelper != "" {
					snap.RootHelper, snap.RootHelperAt = r.RootHelper, clock
				}
			}
			if stale && base != KeyDpkg {
				return nil
			}
			switch {
			case viaPacman:
				c.applyPacman(snap, it.Key, val)
			case viaApk:
				c.applyApk(snap, it.Key, val)
			default:
				c.apply(snap, it.Key, val)
			}
			if base == KeyUnmanagedFiles && snap.RootHelper != "" {
				snap.RootHelperAt = clock
			}
			if base == KeyBundle && snap.AgentBundle != "" {
				snap.AgentBundleAt = clock
			}
			if base == KeyReboot && snap.RebootRequired != nil && !*snap.RebootRequired && (graceKept || c.clock().Sub(clock) > RebootGrace) {
				// An old "0" (item unsupported or just not run) must not mark a kernel build as not booted (see RebootGrace).
				snap.RebootRequired = nil
			}
			if viaPacman && base == KeyDpkg {
				// The same item carries the foreign packages: it is also the origin report.
				got[it.HostID][KeyOrigin] = true
				if stale {
					c.markStale(snap, KeyOrigin, "package list stale")
				} else {
					if snap.ItemClocks == nil {
						snap.ItemClocks = map[string]time.Time{}
					}
					snap.ItemClocks[KeyOrigin] = clock
				}
			}
			switch {
			case base == KeyDpkg:
				snap.PackagesAt = clock
			case checked:
				if snap.ItemClocks == nil {
					snap.ItemClocks = map[string]time.Time{}
				}
				snap.ItemClocks[base] = clock
			}
			return nil
		}
		// The items of the package manager of the host come last: which set (dpkg, rpm or pacman) counts
		// depends on the OS, which is read from the OS item above. The other sets are not read.
		var deferred []zabbix.Item
		for _, it := range selected {
			if isDebKey(it.Key) || isRpmKey(it.Key) || isPacmanKey(it.Key) || isApkKey(it.Key) {
				deferred = append(deferred, it)
				continue
			}
			if err := process(it); err != nil {
				return err
			}
		}
		sets, err := c.packageSets(ctx, snaps, deferred, latest)
		if err != nil {
			return err
		}
		for _, it := range deferred {
			if sets[it.HostID] != keySet(it.Key) {
				continue
			}
			if err := process(it); err != nil {
				return err
			}
		}
		// Not one value could be read: the API answers, but refuses every history read (token
		// rights, a session that ended). That concerns all hosts: the refresh fails and the old
		// snapshot stays, as for a transport failure.
		if readFailed > 0 && readOK == 0 {
			return firstReadErr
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
					c.markStale(snaps[h.ID], k, "item missing or without value")
				}
			}
		}
	}
	out := make([]store.HostSnapshot, 0, len(keep))
	for _, h := range keep {
		out = append(out, *snaps[h.ID])
	}
	if err := c.Store.ReplaceInventory(ctx, out, uninv); err != nil {
		return errors.Join(errStore, err)
	}
	if c.CryptoAgent {
		names := make([]string, len(out))
		for i := range out {
			names[i] = out[i].Name
		}
		c.ingestCrypto(ctx, names, cryptoRes)
	}
	if c.Firmware {
		names := make([]string, len(out))
		for i := range out {
			names[i] = out[i].Name
		}
		c.ingestFirmware(ctx, names, fwRes)
	}
	if c.Kmod {
		names := make([]string, len(out))
		for i := range out {
			names[i] = out[i].Name
		}
		c.ingestKmod(ctx, names, kmodRes)
	}
	if c.GitCheckouts {
		names := make([]string, len(out))
		for i := range out {
			names[i] = out[i].Name
		}
		c.ingestGit(ctx, names, gitRes)
	}
	// the containers changed: which images wait for upstream
	if err := c.Store.SyncUpstreamWait(ctx, advisory.AtNewestRelease); err != nil {
		return errors.Join(errStore, err)
	}
	return nil
}

// packageSets says per host which package-manager item set counts. A known OS decides (pkgSet).
// When the OS is not known now (item stale, unsupported or unreadable), the lists decide: the set
// whose package list holds packages, if exactly one does (the scripts of the other package managers
// answer "@absent"). Otherwise dpkg. The OS of the host stays unknown either way.
func (c *Collector) packageSets(ctx context.Context, snaps map[string]*store.HostSnapshot, items []zabbix.Item,
	latest func(zabbix.Item) (string, time.Time, bool, error)) (map[string]string, error) {
	sets := map[string]string{}
	withList := map[string][]string{} // host id with unknown OS -> sets whose list holds packages
	for _, it := range items {
		s := snaps[it.HostID]
		sets[it.HostID] = pkgSet(s.OS)
		if s.OS != (inventory.OS{}) || !isPackageList(it.Key) {
			continue
		}
		val, _, ok, err := latest(it)
		if err != nil {
			if errors.Is(err, zabbix.ErrTransport) || ctx.Err() != nil {
				return nil, err
			}
			continue // an error of this one item: process reports it if its set is chosen
		}
		if ok && listHasPackages(it.Key, val) {
			withList[it.HostID] = append(withList[it.HostID], keySet(it.Key))
		}
	}
	for id, l := range withList {
		if len(l) == 1 {
			sets[id] = l[0]
		}
	}
	return sets, nil
}

// isPackageList reports whether k is the installed package list of one package manager.
func isPackageList(k string) bool {
	return k == KeyDpkg || k == KeyRpm || k == KeyPacman || k == KeyApk
}

// listHasPackages reports whether the value of the package list item key parses to at least one package.
func listHasPackages(key, val string) bool {
	switch key {
	case KeyPacman:
		l, err := inventory.ParsePacman(val)
		return err == nil && len(l.Packages) > 0
	case KeyApk:
		r, err := inventory.ParseApk(val)
		return err == nil && len(r.Items) > 0
	case KeyRpm:
		r, err := inventory.ParseRpm(val)
		return err == nil && len(r.Items) > 0
	}
	r, err := inventory.ParseDpkg(val)
	return err == nil && len(r.Items) > 0
}

// apply parses one item value into the snapshot. key is the item key (patchsight.*) that selects the
// parser and is what stale/truncated reporting names. A rejected item (bad header,
// too large) leaves that part of the snapshot empty and is logged.
func (c *Collector) apply(s *store.HostSnapshot, rk, val string) {
	var err error
	key := canonKey(rk) // what the snapshot records (stale, truncated) is named by the dpkg key
	switch rk {
	case KeyDpkg, KeyRpm:
		parse := inventory.ParseDpkg
		if rk == KeyRpm {
			parse = inventory.ParseRpm
		}
		var r inventory.Result[inventory.Package]
		if r, err = parse(val); err == nil {
			s.Packages, s.Rejected = r.Items, s.Rejected+r.Rejected
			// The valid rows are scanned. But a dropped line is an installed
			// package that is never scanned, and a list with a header and no
			// rows is no real host of this package manager (or "@absent" on the
			// host that was chosen for it): both make the item incomplete, not clean.
			c.checkPackageList(s, rk, key, r.Rejected, len(r.Items), r.Absent)
		}
	case KeyUpgradable, KeyRpmUpdates:
		parse := inventory.ParseUpgradable
		if rk == KeyRpmUpdates {
			parse = inventory.ParseRpmUpdates
		}
		var r inventory.Result[inventory.Upgradable]
		if r, err = parse(val); err == nil {
			c.setUpgradable(s, r, rk, key)
		}
	case KeyDocker:
		// A deliberate "not covered" of the agent: a gap with its own reason, not a damaged or cut value.
		if gap, users := inventory.ContainerGap(val); gap != "" {
			s.DockerGap, s.DockerGapUsers = gap, users
			c.warned.Warn(c.Log, "containergap\x00"+s.Name+"\x00"+gap, "containers not covered", "host", s.Name, "key", key, "reason", gap)
			return
		}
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
				c.Log.Warn("container list has unreadable lines, treated as not covered", "host", s.Name, "key", key, "rejected_lines", r.Rejected)
				cut(s, key, store.CutBadLines, r.Rejected)
			}
		}
	case KeyOrigin, KeyRpmOrigin:
		parse := inventory.ParseDpkgOrigin
		if rk == KeyRpmOrigin {
			parse = inventory.ParseRpmOrigin
		}
		var o inventory.Origins
		if o, err = parse(val); err == nil && !o.Absent { // "absent": the origin stays unknown, never clean
			s.Origin, s.Rejected = &o, s.Rejected+o.Rejected
			if o.Rejected > 0 {
				// A dropped origin row is a package whose origin is never
				// checked (it could be outside the distribution): not clean.
				c.Log.Warn("origin list has unreadable lines, treated as not covered", "host", s.Name, "key", key, "rejected_lines", o.Rejected)
				cut(s, key, store.CutBadLines, o.Rejected)
			}
		}
	case KeyUnmanagedFiles, KeyUnmanagedProcs:
		parse, dst := inventory.ParseUnmanagedFiles, &s.Files
		if key == KeyUnmanagedProcs {
			parse, dst = inventory.ParseUnmanagedProcs, &s.Procs
		}
		var r inventory.Result[string]
		if r, err = parse(val); err == nil {
			*dst, s.Rejected = &r, s.Rejected+r.Rejected
			if key == KeyUnmanagedFiles {
				s.RootHelper = r.RootHelper
				// Switched on but not working: never complete, even when no path shows up as unreadable.
				if r.RootHelper != "" && !strings.HasPrefix(r.RootHelper, "ok ") {
					cut(s, key, store.CutRootHelper, 0)
				}
			}
			if r.Truncated { // the host cut its list: shown, but not fully covered
				code := store.CutAgentCap
				switch r.CutReason {
				case inventory.CutTime:
					code = store.CutAgentTime
				case inventory.CutUnreadable:
					code = store.CutUnreadableCap
				}
				cut(s, key, code, r.CutListed)
			}
			if r.Rejected > 0 {
				// A dropped path is an unmanaged program that is never shown:
				// the list is incomplete, not "none found".
				c.Log.Warn("unmanaged list has unreadable lines, treated as not covered", "host", s.Name, "key", key, "rejected_lines", r.Rejected)
				cut(s, key, store.CutBadLines, r.Rejected)
			}
			if len(r.Unreadable) > 0 { // paths without read permission: not scanned, never clean
				cut(s, key, store.CutUnreadable, len(r.Unreadable))
				for _, p := range r.Unreadable {
					s.Unreadable = append(s.Unreadable, store.UnreadablePath{Source: key, Path: p})
				}
			}
		}
	case KeyLang:
		var l inventory.LangScan
		if l, err = inventory.ParseLang(val); err == nil {
			if !c.AppPlugins {
				l.Plugins = nil
			}
			s.Rejected += l.Rejected
			if len(l.Unreadable) > 0 {
				cut(s, key, store.CutUnreadable, len(l.Unreadable))
				for _, p := range l.Unreadable {
					s.Unreadable = append(s.Unreadable, store.UnreadablePath{Source: key, Path: p})
				}
			}
			if l.Rejected > 0 {
				// A row that cannot be read is a package that is never matched: not "none found".
				c.Log.Warn("lang list has unreadable rows, treated as not covered", "host", s.Name, "key", key, "rejected_lines", l.Rejected)
				cut(s, key, store.CutBadLines, l.Rejected)
			}
			if age := c.clock().Sub(l.GeneratedAt); age > MaxLangAge || age < -time.Hour {
				// Unknown, not "none": the host's list is too old (or from the future).
				c.Log.Warn("lang inventory outdated, treated as unknown", "host", s.Name, "generated_at", l.GeneratedAt)
			} else {
				s.Lang = &l
			}
		}
	case KeySandboxed:
		var sc inventory.SandboxedScan
		if sc, err = inventory.ParseSandboxed(val); err == nil {
			s.Rejected += sc.Rejected
			if sc.Rejected > 0 || sc.Truncated {
				// A row that cannot be read, a list cut at the host's cap or a directory that the agent could
				// not search: an application may be missing, so the source is not fully covered.
				c.Log.Warn("sandboxed list incomplete, treated as not fully covered", "host", s.Name, "key", key, "rejected_lines", sc.Rejected, "truncated", sc.Truncated)
				if sc.Rejected > 0 {
					cut(s, key, store.CutBadLines, sc.Rejected)
				}
				if sc.Truncated {
					cut(s, key, store.CutAgentCap, 0)
				}
			}
			s.Sandboxed = &sc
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
	case KeyBundle:
		if v := strings.TrimSpace(val); bundleValue.MatchString(v) {
			s.AgentBundle = v
		} else {
			c.Log.Warn("agent bundle value not valid, host counts as outdated", "host", s.Name, "bytes", len(val))
		}
	case KeyReboot:
		var b bool
		if b, err = inventory.ParseReboot(val); err == nil {
			s.RebootRequired = &b
		}
	}
	c.itemError(s, key, val, err)
}

// checkPackageList marks a package list that is incomplete (a dropped row) or empty (no real host of
// this package manager, or "@absent") as not covered.
func (c *Collector) checkPackageList(s *store.HostSnapshot, itemKey, key string, rejected, packages int, absent bool) {
	if rejected > 0 || packages == 0 {
		c.Log.Warn("package list incomplete or empty, treated as not covered", "host", s.Name, "key", itemKey,
			"rejected_lines", rejected, "packages", packages, "absent", absent)
		if rejected > 0 {
			cut(s, key, store.CutBadLines, rejected)
		}
		if packages == 0 {
			cut(s, key, store.CutEmptyList, 0)
		}
	}
}

// setUpgradable stores a parsed update list. "@absent" (the package manager that was chosen for this
// host is not there) is no list and not "nothing to upgrade": the item is not covered.
func (c *Collector) setUpgradable(s *store.HostSnapshot, r inventory.Result[inventory.Upgradable], rk, key string) {
	s.Upgradable, s.Rejected = r.Items, s.Rejected+r.Rejected
	if r.Rejected > 0 {
		c.Log.Warn("update list has rows that could not be read, the update count is unknown", "host", s.Name, "key", rk, "rows", r.Rejected)
		cut(s, key, store.CutBadLines, r.Rejected)
	}
	if r.Absent {
		c.Log.Warn("update list says the package manager is absent, treated as not covered", "host", s.Name, "key", rk)
		cut(s, key, store.CutAbsent, 0)
	}
}

// applyPacman parses a pacman item into the snapshot. slot is the dpkg-family key the item stands for.
func (c *Collector) applyPacman(s *store.HostSnapshot, slot, val string) {
	var err error
	switch slot {
	case KeyDpkg:
		var l inventory.PacmanList
		if l, err = inventory.ParsePacman(val); err == nil {
			s.Packages, s.Rejected = l.Packages, s.Rejected+l.Rejected
			s.Origin = &inventory.Origins{Known: true, Packages: l.Foreign}
			// Same rule as the dpkg list: a dropped row is a package that is never matched, and a
			// list without rows is no real host. Both make the list incomplete, not clean.
			c.checkPackageList(s, KeyPacman, slot, l.Rejected, len(l.Packages), l.Absent)
		}
	case KeyUpgradable:
		var r inventory.Result[inventory.Upgradable]
		if r, err = inventory.ParsePacmanUpgradable(val); err == nil {
			c.setUpgradable(s, r, KeyPacmanUpgradable, slot)
		}
	}
	c.itemError(s, slot, val, err)
}

// applyApk is applyPacman for the apk items of an Alpine Linux host. The apk database has no origin
// report, so the host has no outside-distribution list (the origin source is "known, none listed").
func (c *Collector) applyApk(s *store.HostSnapshot, slot, val string) {
	var err error
	switch slot {
	case KeyDpkg:
		var r inventory.Result[inventory.Package]
		if r, err = inventory.ParseApk(val); err == nil {
			s.Packages, s.Rejected = r.Items, s.Rejected+r.Rejected
			s.Origin = &inventory.Origins{Known: true}
			c.checkPackageList(s, KeyApk, slot, r.Rejected, len(r.Items), r.Absent)
		}
	case KeyUpgradable:
		var r inventory.Result[inventory.Upgradable]
		if r, err = inventory.ParseApkUpgradable(val); err == nil {
			c.setUpgradable(s, r, KeyApkUpgradable, slot)
		}
	}
	c.itemError(s, slot, val, err)
}

// itemReadError decides what a failed history read of one item means. A transport failure of the
// Zabbix API or an ended context concerns every host: it is returned and the refresh stops, the old
// snapshot stays. Any other read error (an API error or a too large answer for this one item) concerns
// only this host: the item is marked stale, so the host is not covered (never clean), and the
// refresh continues with the other items and hosts.
func (c *Collector) itemReadError(ctx context.Context, s *store.HostSnapshot, it zabbix.Item, got map[string]bool, err error) error {
	if err == nil || errors.Is(err, zabbix.ErrTransport) || ctx.Err() != nil {
		return err
	}
	viaPacman := it.Key == KeyPacman
	switch it.Key {
	case KeyPacman, KeyApk:
		it.Key = KeyDpkg
	case KeyPacmanUpgradable, KeyApkUpgradable:
		it.Key = KeyUpgradable
	}
	base := canonKey(it.Key)
	got[base] = true
	c.markStale(s, base, "history read failed", "err", err)
	if viaPacman {
		// The pacman package item is also the origin report of the host.
		got[KeyOrigin] = true
		c.markStale(s, KeyOrigin, "history read failed", "err", err)
	}
	return nil
}

// itemError records what a parse error of an item means for the host: the item is not covered.
func (c *Collector) itemError(s *store.HostSnapshot, key, val string, err error) {
	switch {
	case errors.Is(err, inventory.ErrTruncated) || errors.Is(err, inventory.ErrTooLarge):
		// The value was probably cut by the Zabbix text limit. Whatever this
		// item carries is unknown, not clean: it is listed on the host and
		// turns its coverage state to unknown.
		c.Log.Warn("item value probably truncated, treated as not covered", "host", s.Name, "key", key, "bytes", len(val), "limit", inventory.TruncatedAtBytes)
		if errors.Is(err, inventory.ErrTooLarge) {
			cut(s, key, store.CutTooLarge, len(val))
		} else {
			cut(s, key, store.CutZabbixLimit, len(val))
		}
		s.Rejected++
	case errors.Is(err, inventory.ErrBadEncoding) || errors.Is(err, inventory.ErrBadHeader):
		// A damaged compressed value, an empty one or one without the
		// "#pw-v1" header: never an empty clean list. Handled like a cut
		// value. The value itself is not logged. A failure message of
		// pw-compress.sh (the script failed on the host) gets its own line,
		// so it is not mistaken for a header format problem.
		if script, status, ok := inventory.AgentFailure(val); ok && errors.Is(err, inventory.ErrBadHeader) {
			c.Log.Warn("agent script failed on the host, treated as not covered (its stderr is the item value in Zabbix)", "host", s.Name, "key", key, "script", script, "exit_status", status)
			cut(s, key, store.CutAgentFailed, 0)
		} else {
			c.Log.Warn("item value unreadable, treated as not covered", "host", s.Name, "key", key, "bytes", len(val), "err", err)
			if errors.Is(err, inventory.ErrBadEncoding) {
				cut(s, key, store.CutDecode, 0)
			} else {
				cut(s, key, store.CutNoHeader, 0)
			}
		}
		s.Rejected++
	case err != nil && (key == KeyDpkg || key == KeyUpgradable):
		// Any other error (too many rows, ...) also leaves the package list
		// empty: that is not "no packages" and not clean.
		c.Log.Warn("package item rejected, treated as not covered", "host", s.Name, "key", key, "bytes", len(val), "err", err)
		cut(s, key, store.CutRejected, 0)
		s.Rejected++
	case err != nil:
		// Coverage items, the OS and the reboot flag: the snapshot field stays
		// nil, which the store reads as "unknown" (never as none found).
		c.Log.Warn("item rejected", "host", s.Name, "key", key, "err", err)
		s.Rejected++
	}
}

// cut marks the item key as not fully covered and records why (the host page shows the reason). A second
// reason for the same item is kept too.
func cut(s *store.HostSnapshot, key, code string, n int) {
	s.Truncated = appendOnce(s.Truncated, key)
	for _, c := range s.Cuts {
		if c.Item == key && c.Code == code {
			return
		}
	}
	s.Cuts = append(s.Cuts, store.ItemCut{Item: key, Code: code, N: n})
}

func appendOnce(list []string, key string) []string {
	if slices.Contains(list, key) {
		return list
	}
	return append(list, key)
}

// markStale records a stale checked item on the host and logs one warning (debug while it stays stale).
func (c *Collector) markStale(s *store.HostSnapshot, key, why string, extra ...any) {
	if slices.Contains(s.Stale, key) {
		return
	}
	s.Stale = append(s.Stale, key)
	c.warned.Warn(c.Log, "stale\x00"+s.Name+"\x00"+key, "inventory item stale, host not fully covered", append([]any{"host", s.Name, "key", key, "reason", why}, extra...)...)
}

func (c *Collector) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// InScope returns the hosts that PatchSight takes: those in one of groups (all hosts when groups is
// empty) and in none of exclude ([zabbix] host_groups and exclude_host_groups).
func InScope(hosts []zabbix.Host, groups, exclude []string) []zabbix.Host {
	var out []zabbix.Host
	for _, h := range hosts {
		if (len(groups) > 0 && !inGroups(h.Groups, groups)) || inGroups(h.Groups, exclude) {
			continue
		}
		out = append(out, h)
	}
	return out
}

func inGroups(have, want []string) bool {
	return slices.ContainsFunc(have, func(g string) bool { return slices.Contains(want, g) })
}
