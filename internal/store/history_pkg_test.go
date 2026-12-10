package store

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func histPkgStore(t *testing.T, on bool) (*Store, *time.Time) {
	t.Helper()
	s := open(t)
	s.SetHistory(HistoryOptions{Enabled: on})
	clock := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	return s, &clock
}

func debs(spec ...string) []inventory.Package {
	var out []inventory.Package
	for i := 0; i+1 < len(spec); i += 2 {
		out = append(out, inventory.Package{Name: spec[i], Version: spec[i+1], Arch: "amd64", SourceName: spec[i]})
	}
	return out
}

func histCount(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func histRows(t *testing.T, s *Store) int {
	t.Helper()
	n := 0
	for _, tbl := range []string{"pkg_changes", "host_events", "pkg_last_good", "daily_host_activity"} {
		n += histCount(t, s, `SELECT COUNT(*) FROM `+tbl)
	}
	return n
}

func mustSnap(t *testing.T, s *Store, hosts ...HostSnapshot) {
	t.Helper()
	if err := s.ReplaceSnapshot(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryPkgDisabledWritesNothing(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, false)
	h := HostSnapshot{Name: "a", ZabbixID: "1", Packages: debs("x", "1", "y", "1")}
	mustSnap(t, s, h)
	*clock = clock.Add(time.Hour)
	h.Packages = debs("x", "2")
	mustSnap(t, s, h)
	mustSnap(t, s)
	if n := histRows(t, s); n != 0 {
		t.Fatalf("%d history rows with history off", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM hist_hosts WHERE pkg_hash<>''`); n != 0 {
		t.Fatal("hash written with history off")
	}
}

func TestHistoryPkgBaselineUnchangedAndChange(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	h := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: clock.Add(-time.Minute), Packages: debs("x", "1", "y", "1")}
	mustSnap(t, s, h)
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 0 {
		t.Fatalf("baseline wrote %d changes", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='baseline' AND a='deb' AND b='2'`); n != 1 {
		t.Fatalf("baseline events %d", n)
	}
	before := histRows(t, s)
	for i := 0; i < 3; i++ {
		*clock = clock.Add(time.Hour)
		h.PackagesAt = *clock
		mustSnap(t, s, h)
	}
	if after := histRows(t, s); after != before {
		t.Fatalf("unchanged snapshots wrote %d rows", after-before)
	}
	*clock = clock.Add(time.Hour)
	h.PackagesAt = *clock
	h.Packages = debs("x", "2", "z", "1")
	mustSnap(t, s, h)
	type ch struct {
		name, o, n string
		from, to   int64
	}
	var got []ch
	rows, err := s.db.Query(`SELECT name, old_version, new_version, window_from, window_to FROM pkg_changes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var c ch
		if err := rows.Scan(&c.name, &c.o, &c.n, &c.from, &c.to); err != nil {
			t.Fatal(err)
		}
		got = append(got, c)
	}
	_ = rows.Close()
	if len(got) != 3 || got[0] != (ch{"x", "1", "2", got[0].from, got[0].to}) || got[1].name != "y" || got[1].n != "" || got[2].name != "z" || got[2].o != "" {
		t.Fatalf("%+v", got)
	}
	if got[0].to != clock.Unix() || got[0].from >= got[0].to {
		t.Fatalf("window %+v", got[0])
	}
	if n := histCount(t, s, `SELECT pkg_changed FROM daily_host_activity`); n != 3 {
		t.Fatalf("activity %d", n)
	}
}

func TestHistoryPkgGapAndRecovery(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	base := debs("a", "1", "b", "1", "c", "1")
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: base})
	*clock = clock.Add(time.Hour)
	trunc := HostSnapshot{Name: "h", ZabbixID: "1", Truncated: []string{"patchsight.dpkg"}, Packages: debs("a", "1")}
	mustSnap(t, s, trunc)
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 0 {
		t.Fatalf("truncated item wrote %d changes", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory' AND until_at IS NULL`); n != 1 {
		t.Fatalf("gap events %d", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_last_good`); n != 3 {
		t.Fatalf("last_good %d", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM hist_hosts WHERE pkg_gap_since IS NOT NULL`); n != 1 {
		t.Fatal("pkg_gap_since not set")
	}
	// a second bad snapshot adds nothing (stale item this time)
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Stale: []string{"patchwarden.dpkg"}})
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory'`); n != 1 {
		t.Fatalf("second gap event: %d", n)
	}
	// recovery: exact diff against the copy
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("a", "2", "b", "1", "d", "1")})
	rows, err := s.db.Query(`SELECT name, old_version, new_version, after_gap FROM pkg_changes ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var n, o, nw string
		var ag int
		if err := rows.Scan(&n, &o, &nw, &ag); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s:%s>%s:%d", n, o, nw, ag))
	}
	_ = rows.Close()
	want := []string{"a:1>2:1", "c:1>:1", "d:>1:1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_last_good`); n != 0 {
		t.Fatalf("last_good not cleaned: %d", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory' AND until_at IS NOT NULL`); n != 1 {
		t.Fatal("gap not closed")
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM hist_hosts WHERE pkg_gap_since IS NOT NULL`); n != 0 {
		t.Fatal("pkg_gap_since not cleared")
	}
}

func TestHistoryPkgHostEvents(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	yes, no := true, false
	mk := func(name, tenant string, reboot *bool, os string, pk ...string) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: "1", TenantID: tenant, RebootRequired: reboot, OS: inventory.OS{Pretty: os}, Packages: debs(pk...)}
	}
	ev := func(kind string) int { return histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind=?`, kind) }
	mustSnap(t, s, mk("a", "t1", &no, "Debian 12", "x", "1"), HostSnapshot{Name: "other", ZabbixID: "2"})
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, mk("a", "t2", &yes, "Debian 13", "x", "1"), HostSnapshot{Name: "other", ZabbixID: "2"})
	for _, k := range []string{"tenant", "reboot_on", "os"} {
		if ev(k) != 1 {
			t.Errorf("%s events %d", k, ev(k))
		}
	}
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, mk("a2", "t2", &yes, "Debian 13", "x", "1"), HostSnapshot{Name: "other", ZabbixID: "2"})
	if ev("renamed") != 1 || histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`) != 0 {
		t.Error("rename")
	}
	// gone, then back with a changed list: exact diff, no mass install
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "other", ZabbixID: "2"})
	if ev("gone") != 1 {
		t.Error("gone event")
	}
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, mk("a2", "t2", &yes, "Debian 13", "x", "2"), HostSnapshot{Name: "other", ZabbixID: "2"})
	if ev("returned") != 1 {
		t.Error("returned event")
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE name='x' AND old_version='1' AND new_version='2' AND after_gap=1`); n != 1 {
		t.Errorf("return diff %d", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 1 {
		t.Errorf("changes %d", n)
	}
	if histCount(t, s, `SELECT COUNT(*) FROM pkg_last_good`) != 0 {
		t.Error("last_good left")
	}
}

func TestHistoryPkgRunLink(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	ctx := context.Background()
	mk := func(v string) HostSnapshot {
		return HostSnapshot{Name: "h", ZabbixID: "1", PackagesAt: *clock, Packages: debs("openssl", v)}
	}
	mustSnap(t, s, mk("1"))
	*clock = clock.Add(10 * time.Minute)
	created := clock.Add(time.Minute).UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `INSERT INTO approvals(host,template,params,requested_by,created_at,status) VALUES ('h','t','{}','u',?, 'started')`, created)
	if err != nil {
		t.Fatal(err)
	}
	aid, _ := res.LastInsertId()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO proposals(host,template,state,targets,target_hash,approval_id,task_finished_at,created_at,updated_at) VALUES ('h','t','awaiting_rescan',?, 'x',?,?,?,?)`,
		`[{"vuln_id":"CVE-1","pkg":"openssl","installed":"1","fixed_version":"2"}]`, aid, clock.Add(3*time.Minute).UTC().Format(time.RFC3339Nano), created, created); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(10 * time.Minute)
	mustSnap(t, s, mk("2"))
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE approval_id=? AND link=2`, aid); n != 1 {
		t.Fatalf("link 2: %d", n)
	}
	// a later change outside any run window has no link
	*clock = clock.Add(5 * time.Hour)
	mustSnap(t, s, mk("3"))
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE approval_id=0 AND link=0`); n != 1 {
		t.Fatalf("unlinked: %d", n)
	}
}

// histReplay is the oracle: baseline events and pkg_changes applied in order.
type histReplay struct {
	state map[int64]map[histPkgKey]string
	lastC int64
	lastE int64
}

func (r *histReplay) step(t *testing.T, s *Store) {
	t.Helper()
	// baselines: take the current stream list of the host
	rows, err := s.db.Query(`SELECT e.id, e.host_id, e.a, h.name FROM host_events e JOIN hist_hosts h ON h.id=e.host_id WHERE e.kind='baseline' AND e.id>? ORDER BY e.id`, r.lastE)
	if err != nil {
		t.Fatal(err)
	}
	type be struct {
		id, host int64
		stream   string
		name     string
	}
	var bes []be
	for rows.Next() {
		var b be
		if err := rows.Scan(&b.id, &b.host, &b.stream, &b.name); err != nil {
			t.Fatal(err)
		}
		bes = append(bes, b)
	}
	_ = rows.Close()
	for _, b := range bes {
		r.lastE = b.id
		if r.state[b.host] == nil {
			r.state[b.host] = map[histPkgKey]string{}
		}
		for k := range r.state[b.host] {
			if (b.stream == histStreamDeb) == (k.kind == histStreamDeb) {
				delete(r.state[b.host], k)
			}
		}
		for k, v := range histDBSet(t, s, b.name, b.stream) {
			r.state[b.host][k] = v
		}
	}
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM host_events`).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	crow, err := s.db.Query(`SELECT id, host_id, kind, name, arch, old_version, new_version FROM pkg_changes WHERE id>? ORDER BY id`, r.lastC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = crow.Close() }()
	for crow.Next() {
		var id, host int64
		var k histPkgKey
		var o, n string
		if err := crow.Scan(&id, &host, &k.kind, &k.name, &k.arch, &o, &n); err != nil {
			t.Fatal(err)
		}
		r.lastC = id
		m := r.state[host]
		if m == nil {
			m = map[histPkgKey]string{}
			r.state[host] = m
		}
		if m[k] != o {
			t.Fatalf("change %d of host %d %v: old_version %q but replay has %q", id, host, k, o, m[k])
		}
		if n == "" {
			delete(m, k)
		} else {
			m[k] = n
		}
	}
}

func histDBSet(t *testing.T, s *Store, host, stream string) map[histPkgKey]string {
	t.Helper()
	out := map[histPkgKey]string{}
	if stream == histStreamDeb {
		rows, err := s.db.Query(`SELECT name, arch, version FROM packages WHERE host=?`, host)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			k := histPkgKey{kind: histStreamDeb}
			var v string
			if err := rows.Scan(&k.name, &k.arch, &v); err != nil {
				t.Fatal(err)
			}
			out[k] = v
		}
		_ = rows.Close()
		return out
	}
	rows, err := s.db.Query(`SELECT ecosystem, name, version FROM lang_packages WHERE host=?`, host)
	if err != nil {
		t.Fatal(err)
	}
	var lp []inventory.LangPackage
	for rows.Next() {
		var p inventory.LangPackage
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version); err != nil {
			t.Fatal(err)
		}
		lp = append(lp, p)
	}
	_ = rows.Close()
	for k, v := range histLangSet(lp) {
		out[k] = v.version
	}
	return out
}

func TestHistoryPkgReplayOracle(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	rng := rand.New(rand.NewSource(7))
	type hostModel struct {
		zid    string
		name   string
		deb    map[string]string
		lang   map[string]string
		absent bool
	}
	hosts := make([]*hostModel, 6)
	for i := range hosts {
		hosts[i] = &hostModel{zid: fmt.Sprint(i + 1), name: fmt.Sprintf("h%d", i), deb: map[string]string{}, lang: map[string]string{}, absent: i >= 4}
		for j := 0; j < 20; j++ {
			hosts[i].deb[fmt.Sprintf("p%d", j)] = "1"
		}
		hosts[i].lang["requests"] = "2.0"
	}
	oracle := &histReplay{state: map[int64]map[histPkgKey]string{}}
	renames := 0
	for stepN := 0; stepN < 200; stepN++ {
		*clock = clock.Add(time.Hour)
		var snaps []HostSnapshot
		for _, h := range hosts {
			for m := rng.Intn(4); m > 0; m-- {
				name := fmt.Sprintf("p%d", rng.Intn(30))
				switch rng.Intn(4) {
				case 0, 1: // install / upgrade
					v := h.deb[name]
					h.deb[name] = fmt.Sprint(len(v) + rng.Intn(3) + 1)
				case 2: // downgrade
					if v := h.deb[name]; v != "" {
						h.deb[name] = "0" + v
					}
				default: // remove
					delete(h.deb, name)
				}
			}
			if rng.Intn(5) == 0 {
				h.lang[fmt.Sprintf("l%d", rng.Intn(4))] = fmt.Sprint(rng.Intn(3))
			}
			if rng.Intn(6) == 0 {
				delete(h.lang, fmt.Sprintf("l%d", rng.Intn(4)))
			}
			switch r := rng.Intn(25); {
			case r == 0:
				h.absent = !h.absent
			case r == 1 && !h.absent && renames < 6:
				h.name += "x"
				renames++
			}
			if h.absent {
				continue
			}
			hs := HostSnapshot{Name: h.name, ZabbixID: h.zid, PackagesAt: *clock}
			if rng.Intn(10) == 0 {
				hs.Truncated = []string{"patchsight.dpkg"}
				hs.Packages = debs() // the collector delivers an empty or cut list
			} else {
				for n, v := range h.deb {
					hs.Packages = append(hs.Packages, inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: n})
				}
				sort.Slice(hs.Packages, func(i, j int) bool { return hs.Packages[i].Name < hs.Packages[j].Name })
			}
			if rng.Intn(8) != 0 {
				ls := &inventory.LangScan{GeneratedAt: *clock, Truncated: rng.Intn(12) == 0}
				for n, v := range h.lang {
					ls.Packages = append(ls.Packages, inventory.LangPackage{Ecosystem: "pypi", Name: n, Version: v, Count: 1})
				}
				sort.Slice(ls.Packages, func(i, j int) bool { return ls.Packages[i].Name < ls.Packages[j].Name })
				hs.Lang = ls
			}
			snaps = append(snaps, hs)
		}
		mustSnap(t, s, snaps...)
		oracle.step(t, s)
		// compare every stream that is not in an open gap
		for _, hs := range snaps {
			var id int64
			if err := s.db.QueryRow(`SELECT id FROM hist_hosts WHERE name=?`, hs.Name).Scan(&id); err != nil {
				t.Fatal(err)
			}
			for _, st := range []string{histStreamDeb, histStreamLang} {
				if histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND kind='gap_inventory' AND until_at IS NULL AND a=?`, id, st) > 0 {
					continue
				}
				if st == histStreamLang && histCount(t, s, `SELECT COUNT(*) FROM hist_hosts WHERE id=? AND lang_hash=''`, id) == 1 {
					continue
				}
				if st == histStreamLang && hs.Lang == nil {
					continue
				}
				want := histDBSet(t, s, hs.Name, st)
				got := map[histPkgKey]string{}
				for k, v := range oracle.state[id] {
					if (st == histStreamDeb) == (k.kind == histStreamDeb) {
						got[k] = v
					}
				}
				if fmt.Sprint(want) != fmt.Sprint(got) {
					t.Fatalf("step %d host %s stream %s: replay differs\nreplay %v\ndb     %v", stepN, hs.Name, st, got, want)
				}
			}
		}
	}
	if histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`) < 100 {
		t.Error("oracle ran with too few changes")
	}
	if histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory'`) == 0 ||
		histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gone'`) == 0 {
		t.Error("oracle never hit a gap or a gone host")
	}
}
