package store

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"patchsight/internal/inventory"
)

// carryStaleContainers keeps the containers of a host whose container list is not reported now.
//
// A host whose docker item is old, unsupported or unreadable arrives in the snapshot with
// ContainersKnown = false and no containers. Replacing the rows by nothing made every container
// finding of that host disappear from every count: "not covered" read as "fixed". Here the rows
// of the last list are carried over into the new snapshot, marked with stale_since (the time
// the list was first missing; it stays while the list stays missing). A host that reports a list
// again replaces them with the real state; a host that leaves the inventory takes them with it
// (the rows are not carried for a host that is not in the snapshot). The history hooks see the
// containers as still there and write nothing: a list that is missing closes no deployment and no
// finding life. The coverage state of the host stays "unknown".
//
// The last list is the one of the same Zabbix host, not of the same name: a new machine that reuses
// a name gets nothing of the old one, and a renamed host keeps its containers. A host without a
// Zabbix id (never from the collector) is matched by name.
func (s *Store) carryStaleContainers(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot) ([]HostSnapshot, error) {
	var out []HostSnapshot // allocated when the first host needs a copy: the caller's slice is not changed
	now := s.ts()
	for i, h := range hosts {
		if h.ContainersKnown && !slices.Contains(h.Stale, keyDocker) { // a current list
			continue
		}
		if len(h.Containers) > 0 { // containers given without a known list: they are not a current list either
			if out == nil {
				out = append([]HostSnapshot(nil), hosts...)
			}
			out[i].Containers = append([]inventory.Container(nil), h.Containers...)
			for j := range out[i].Containers {
				if out[i].Containers[j].StaleSince == "" {
					out[i].Containers[j].StaleSince = now
				}
			}
			continue
		}
		cs, err := queryAllTx(ctx, tx, `SELECT name,image_ref,image_digest,compose_project,state,scan_ref,skip_reason,compose_working_dir,compose_config_files,stale_since,registry_digest,registry_ref,image_source,image_version
 FROM containers WHERE host IN (SELECT name FROM hosts WHERE zabbix_id=?1 AND (?1<>'' OR name=?2)) ORDER BY name`,
			func(r *sql.Rows, c *inventory.Container) error {
				return r.Scan(&c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ScanRef, &c.SkipReason, &c.ComposeWorkingDir, &c.ComposeConfigFiles, &c.StaleSince, &c.RegistryDigest, &c.RegistryRef, &c.ImageSource, &c.ImageVersion)
			}, h.ZabbixID, h.Name)
		if err != nil {
			return nil, err
		}
		if len(cs) == 0 {
			continue
		}
		for j := range cs {
			if cs[j].StaleSince == "" {
				cs[j].StaleSince = now
			}
		}
		if out == nil {
			out = append([]HostSnapshot(nil), hosts...)
		}
		out[i].Containers = cs
	}
	if out == nil {
		return hosts, nil
	}
	return out, nil
}

// StaleSinceTime parses a stale_since value ("" = zero time).
func StaleSinceTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t
}

// StaleSinceLabel is a stale_since value as "2026-11-28 03:15 UTC" ("an unknown time" when it is empty).
func StaleSinceLabel(v string) string {
	t := StaleSinceTime(v)
	if t.IsZero() {
		return "an unknown time"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// StaleContainerHosts counts the hosts whose container list is not reported now (their last known
// containers are kept) and returns the earliest time one of the lists went missing. Counts only: the
// configuration warnings of a global user show it.
func (s *Store) StaleContainerHosts(ctx context.Context) (n int, since string, err error) {
	var m sql.NullString
	err = s.q().QueryRowContext(ctx, `SELECT COUNT(DISTINCT host), MIN(stale_since) FROM containers WHERE stale_since<>''`).Scan(&n, &m)
	return n, m.String, err
}
