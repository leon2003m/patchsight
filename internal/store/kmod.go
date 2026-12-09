package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"patchsight/internal/inventory"
)

// Kernel modules and NIC drivers (docs/KMOD.md): what the hosts report in the Zabbix item
// patchsight.kmod. In-tree modules and modules that a package owns are covered by the kernel or the
// package. A module built outside the kernel tree that no package owns is shown on the host as "not
// scanned" and counted as not covered, until an admin confirms the product (kind "kmod" of the
// confirmations of unmanaged software). A host with no usable list is not covered, never clean.

// KmodTimeString formats a time the way the kmod tables store it.
func KmodTimeString(t time.Time) string { return t.UTC().Format(cryptoTime) }

// RecordKmodScan replaces the modules, DKMS builds and NIC drivers of host with the ones of the scan.
// It refreshes the inventory counts of the host.
func (s *Store) RecordKmodScan(ctx context.Context, host string, k inventory.KmodScan, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range []string{"kmod_modules", "kmod_dkms", "kmod_nics"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE host=?1`, host); err != nil { // #nosec G202 -- constant table names
			return err
		}
	}
	// A system container has the kernel of its hypervisor: its modules are the modules of that host kernel,
	// which the hypervisor reports itself. They are stored, but not out-of-tree here, so the container is not
	// marked as not covered for them. Any other or unknown type keeps the strict rule.
	hostKernel := IsSystemContainer(k.Container)
	for _, m := range k.Modules {
		if hostKernel {
			m.OutOfTree = false
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO kmod_modules(host,name,version,srcversion,vermagic,path,taint,owner,out_of_tree) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)`,
			host, m.Name, m.Version, m.SrcVersion, m.Vermagic, m.Path, m.Taint, m.Owner, m.OutOfTree); err != nil {
			return err
		}
	}
	for _, d := range k.DKMS {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kmod_dkms(host,name,version,kernel,arch,state) VALUES(?1,?2,?3,?4,?5,?6)`, host, d.Name, d.Version, d.Kernel, d.Arch, d.State); err != nil {
			return err
		}
	}
	for _, n := range k.NICs {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO kmod_nics(host,iface,driver,version) VALUES(?1,?2,?3,?4)`, host, n.Iface, n.Driver, n.Version); err != nil {
			return err
		}
	}
	errs, _ := json.Marshal(append([]string{}, k.Errors...))
	if _, err := tx.ExecContext(ctx, `INSERT INTO kmod_hosts(host,reason,generated,updated_at,errors) VALUES(?1,'',?2,?3,?4)
ON CONFLICT(host) DO UPDATE SET reason='', generated=excluded.generated, updated_at=excluded.updated_at, errors=excluded.errors`,
		host, KmodTimeString(k.GeneratedAt), KmodTimeString(now), string(errs)); err != nil {
		return err
	}
	if err := s.refreshRollups(ctx, tx, []string{host}, partInv); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordKmodGaps marks the hosts in gaps (host -> reason) as having no usable list now. Their stored
// modules are removed: an old list must not be shown as current. It returns how many hosts changed.
func (s *Store) RecordKmodGaps(ctx context.Context, gaps map[string]string, now time.Time) (int, error) {
	if len(gaps) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	changed := 0
	for host, reason := range gaps {
		var rs string
		err := tx.QueryRowContext(ctx, `SELECT reason FROM kmod_hosts WHERE host=?1`, host).Scan(&rs)
		if err == nil && rs == reason {
			continue
		}
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		for _, t := range []string{"kmod_modules", "kmod_dkms", "kmod_nics"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE host=?1`, host); err != nil { // #nosec G202 -- constant table names
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO kmod_hosts(host,reason,generated,updated_at) VALUES(?1,?2,'',?3)
ON CONFLICT(host) DO UPDATE SET reason=excluded.reason, generated='', updated_at=excluded.updated_at, errors='[]'`, host, reason, KmodTimeString(now)); err != nil {
			return 0, err
		}
		if err := s.refreshRollups(ctx, tx, []string{host}, partInv); err != nil {
			return 0, err
		}
		changed++
	}
	return changed, tx.Commit()
}

// KmodScanTimes returns, per host with a current list, the time of the scan that is stored. The
// collector skips a scan that is already stored.
func (s *Store) KmodScanTimes(ctx context.Context) (map[string]string, error) {
	return s.hostTimes(ctx, `SELECT host, generated FROM kmod_hosts WHERE reason=''`)
}

// PruneKmodHosts deletes the rows of hosts that are not in keep any more (not in the inventory).
func (s *Store) PruneKmodHosts(ctx context.Context, keep map[string]bool) error {
	return s.pruneHosts(ctx, "kmod_hosts", keep, "kmod_modules", "kmod_dkms", "kmod_nics")
}

// KmodGap is a host that has no usable module list: it is not covered for kernel modules.
type KmodGap struct{ Host, Reason string }

// KmodNotCovered returns the hosts that have a kmod row but no current list, by host name.
func (s *Store) KmodNotCovered(ctx context.Context) ([]KmodGap, error) {
	return queryAll(ctx, s.q(), `SELECT host, reason FROM kmod_hosts WHERE reason<>'' ORDER BY host`,
		func(r *sql.Rows, v *KmodGap) error { return r.Scan(&v.Host, &v.Reason) })
}
