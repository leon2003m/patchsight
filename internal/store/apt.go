package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"patchsight/internal/inventory"
)

// keyUpgradable is the Zabbix item key of apt upgradable (collector.KeyUpgradable).
const keyUpgradable = "patchsight.apt.upgradable"

// HostApt is what apt on a host offers: the candidate version of every package
// that has a pending upgrade. fixplan uses it to tell whether a fixed version
// is reachable with "apt-get install --only-upgrade".
//
// Usable is false when the data cannot be trusted as current: the host has no
// row, the upgradable item is missing, stale, unreadable or truncated, or the
// host's inventory is older than MaxItemAge. Then Candidates may hold old rows
// and must not be read (an empty list of a usable host means "nothing to upgrade").
type HostApt struct {
	Usable bool
	// Candidates maps a package name to its candidate version. A name with pending upgrades of several
	// architectures (ForeignNames) has the lowest of them: the fix counts only if every one reaches it.
	Candidates map[string]string
	// ForeignNames holds, for a name with a pending upgrade of a foreign architecture, the names an apt
	// command must use ("libfoo:i386", and "libfoo" too if the native package has its own upgrade). Else nil.
	ForeignNames map[string][]string
	// Manager is the package manager of the host: ManagerDnf or ManagerZypper for an RPM host
	// (the "upgradable" data then comes from patchsight.rpm.updates), ManagerApk for Alpine Linux, "" = apt. The fix plan
	// writes the command and compares versions by it.
	Manager string
}

// Package managers of HostApt.Manager (apt is the empty value).
const (
	ManagerDnf    = "dnf"
	ManagerZypper = "zypper"
	ManagerApk    = "apk"
)

// managerOf returns the HostApt.Manager of a host with the OS id (hosts.os_id).
func managerOf(osID string) string {
	o := inventory.OS{ID: osID}
	switch {
	case o.PackageFormat() == inventory.FormatAPK:
		return ManagerApk
	case o.Zypper():
		return ManagerZypper
	case o.PackageFormat() == inventory.FormatRPM:
		return ManagerDnf
	}
	return ""
}

// HostApts returns the apt data of the given hosts (every name in hosts has an
// entry; an unknown host is not Usable). The caller has already checked that
// the hosts are visible to its scope. Two queries, whatever the host count.
func (s *Store) HostApts(ctx context.Context, hosts []string) (map[string]*HostApt, error) {
	out := make(map[string]*HostApt, len(hosts))
	for _, h := range hosts {
		out[h] = &HostApt{Candidates: map[string]string{}}
	}
	if len(hosts) == 0 {
		return out, nil
	}
	b, _ := json.Marshal(hosts) // []string always marshals
	names := string(b)
	rows, err := s.db.QueryContext(ctx, `SELECT name, truncated_items, stale_items, packages_at, updated_at, `+itemClocksSQL+`, os_id FROM hosts h
 WHERE name IN (SELECT value FROM json_each(?1))`, names)
	if err != nil {
		return nil, err
	}
	// every return path; the Close below also frees the single pool connection early
	defer rows.Close()
	orders := make(map[string]VersionOrder, len(hosts)) // the version order of each host's package manager
	for rows.Next() {
		var name, trunc, stale, pkgsAt, updated, clocks, osID string
		if err := rows.Scan(&name, &trunc, &stale, &pkgsAt, &updated, &clocks, &osID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out[name].Manager = managerOf(osID)
		orders[name] = VersionOrderForOS(osID)
		st := ageStale(splitItems(stale), pkgsAt, updated, clocks, s.now())
		out[name].Usable = !slices.Contains(splitItems(trunc), keyUpgradable) &&
			!slices.Contains(st, keyUpgradable) && !slices.Contains(st, keyPackages)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close() // the pool has one connection: release it before the next query
	type cand struct{ host, name, candidate string }
	cs, err := queryAll(ctx, s.db, `SELECT host, name, candidate FROM upgradable WHERE host IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, c *cand) error { return r.Scan(&c.host, &c.name, &c.candidate) }, names)
	if err != nil {
		return nil, err
	}
	order := func(host string) VersionOrder {
		if o := orders[host]; o != nil {
			return o
		}
		return CompareDebVersions
	}
	best := map[[2]string]string{} // host, row name -> highest candidate
	for _, c := range cs {
		k := [2]string{c.host, c.name}
		if old, ok := best[k]; !ok || order(c.host)(c.candidate, old) > 0 {
			best[k] = c.candidate
		}
	}
	keys := slices.SortedFunc(maps.Keys(best), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	foreign := map[[2]string]bool{} // host, plain name with a foreign row
	for _, k := range keys {
		if base, arch := SplitAptName(k[1]); arch != "" {
			foreign[[2]string{k[0], base}] = true
		}
	}
	for _, k := range keys {
		a := out[k[0]]
		if a == nil {
			continue
		}
		base, _ := SplitAptName(k[1])
		if old, ok := a.Candidates[base]; !ok || order(k[0])(best[k], old) < 0 {
			a.Candidates[base] = best[k]
		}
		if foreign[[2]string{k[0], base}] {
			if a.ForeignNames == nil {
				a.ForeignNames = map[string][]string{}
			}
			a.ForeignNames[base] = append(a.ForeignNames[base], k[1])
		}
	}
	return out, nil
}

// SplitAptName splits the name of an update row "name:arch" (arch "" for a native package).
func SplitAptName(n string) (name, arch string) {
	name, arch, _ = strings.Cut(n, ":")
	return name, arch
}

// upgradableNameSQL is SplitAptName's name for the upgradable row u.
const upgradableNameSQL = `CASE WHEN instr(u.name,':')>0 THEN substr(u.name,1,instr(u.name,':')-1) ELSE u.name END`

// HostApt is HostApts for one host.
func (s *Store) HostApt(ctx context.Context, host string) (*HostApt, error) {
	m, err := s.HostApts(ctx, []string{host})
	if err != nil {
		return nil, err
	}
	return m[host], nil
}

// HostAptScoped is HostApt for a host in sc; a host outside it gets an unusable,
// empty HostApt (the same as an unknown host).
func (s *Store) HostAptScoped(ctx context.Context, sc Scope, host string) (*HostApt, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		return &HostApt{Candidates: map[string]string{}}, err
	}
	return s.HostApt(ctx, host)
}

// InactiveKernelsScoped is InactiveKernels for a host in sc (nil outside it).
func (s *Store) InactiveKernelsScoped(ctx context.Context, sc Scope, host string) (map[[2]string]bool, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		return nil, err
	}
	return s.inactiveKernels(ctx, host)
}

// InactiveKernels is the set of group keys (source name and version, or
// package name and version) of the host's kernel builds that are not booted
// (see InactiveKernelBuilds). Nil if the reboot flag is unknown or true.
func (s *Store) InactiveKernels(ctx context.Context, host string) (map[[2]string]bool, error) {
	return s.inactiveKernels(ctx, host)
}

// KernelGroupKey is the key of InactiveKernels for a package: its source build,
// or the package itself when the source is unknown.
func KernelGroupKey(src, srcVer, pkg, installed string) [2]string {
	return kernelGroupKey(src, srcVer, pkg, installed)
}
