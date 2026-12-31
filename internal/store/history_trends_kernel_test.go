package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// A kernel update closes thousands of CVEs in one week. The trends read gives the kernel
// part of opened and fixed apart, so the page can draw the other weeks readable.
func TestHistoryTrendsKernelPart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	s.SetHistory(HistoryOptions{Enabled: true})
	now := time.Now().Unix()
	day := now/86400 - 10
	if _, err := s.db.ExecContext(ctx, `INSERT INTO hist_hosts(name, zabbix_id, tenant_id, first_seen) VALUES ('host-a', '1', '', 0)`); err != nil {
		t.Fatal(err)
	}
	var hid int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM hist_hosts WHERE name = 'host-a'`).Scan(&hid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO history_state(k, v) VALUES ('recording_since', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, fmt.Sprint((day-30)*86400)); err != nil {
		t.Fatal(err)
	}
	// 5 kernel CVEs and 2 ordinary ones opened on `day`, the 5 kernel ones fixed a day later
	ins := func(vuln, pkg string, closed bool) {
		var closedAt, reason, chg any
		if closed {
			closedAt, reason = (day+1)*86400+100, 1
			chg = 1
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, opened_at, opened_after, present_since, closed_at, reason, pkg_change_id)
			VALUES (?, 'deb', ?, ?, ?, '1', 1, 0, 0, '2', ?, 0, 0, ?, ?, ?)`, hid, vuln, "src-"+pkg, pkg, day*86400+50, closedAt, reason, chg); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		ins(fmt.Sprintf("CVE-2026-%04d", i), "linux-image-6.8.0-1-generic", true)
	}
	ins("CVE-2026-1001", "libssl3", false)
	ins("CVE-2026-1002", "bash", false)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO daily_host_activity(day, host_id, opened, fixed) VALUES (?, ?, 7, 0), (?, ?, 0, 5)`, day, hid, day+1, hid); err != nil {
		t.Fatal(err)
	}
	tr, err := s.HistoryTrends(ctx, AllScope, (day-14)*86400, now+86400)
	if err != nil {
		t.Fatal(err)
	}
	var o, f, ko, kf int
	for _, w := range tr.Weeks {
		o, f, ko, kf = o+w.Opened, f+w.Fixed, ko+w.KernelOpened, kf+w.KernelFixed
	}
	if o != 7 || f != 5 || ko != 5 || kf != 5 {
		t.Errorf("opened %d fixed %d, kernel opened %d fixed %d; want 7, 5, 5, 5", o, f, ko, kf)
	}
}
