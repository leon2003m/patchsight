package store

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// seedHistLives fills a store with synthetic history for the open-day tests: hosts spread
// over four tenants (every 20th host has left the inventory), and n finding lives of
// vulns CVEs and gs source packages. About one life in five is closed; a life of a gone
// host that is still open ends with the host (as the read side treats it). Days are
// relative to base. The open lives are unique on (host, vuln, gs), as fl_open demands.
func seedHistLives(t testing.TB, s *Store, hosts, n, vulns, gs int, base int64, seed int64) {
	t.Helper()
	ctx := context.Background()
	rng := rand.New(rand.NewSource(seed))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for i := 1; i <= hosts; i++ {
		var gone any
		if i%20 == 0 {
			gone = base - int64(rng.Intn(300))*86400 + int64(rng.Intn(86400))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO hist_hosts(id, name, zabbix_id, tenant_id, first_seen, gone_at) VALUES (?,?,?,?,?,?)`,
			i, fmt.Sprintf("h%04d", i), "", fmt.Sprintf("t%d", i%4), base-400*86400, gone); err != nil {
			t.Fatal(err)
		}
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, opened_at, opened_after, present_since, closed_at, reason)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		t.Fatal(err)
	}
	open := map[[3]int]bool{}
	for i := 0; i < n; i++ {
		h := 1 + rng.Intn(hosts)
		v := int(float64(vulns) * rng.Float64() * rng.Float64()) // few CVEs on many hosts
		g := rng.Intn(gs)
		opened := base - int64(rng.Intn(400*86400))
		var closed any
		if rng.Intn(5) == 0 {
			closed = opened + int64(rng.Intn(100*86400)) + 1
		} else if open[[3]int{h, v, g}] {
			continue
		} else {
			open[[3]int{h, v, g}] = true
		}
		if _, err := ins.ExecContext(ctx, h, "deb", fmt.Sprintf("CVE-%d", v), fmt.Sprintf("src%d", g), "p", "1", rng.Intn(5), 0, opened, "", opened, 0, 0, closed, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

var _ = time.Now
