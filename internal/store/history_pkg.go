package store

// Patch history, package capture (docs/HISTORY-DESIGN.md 2.1 items 1-5, 7, 8).
//
// Per host and stream (os = the OS package list, lang = pypi/npm lists) the hook keeps
// a hash of the last recorded list in hist_hosts. An unchanged list costs one
// hash and writes nothing. A changed list is diffed against the old rows of
// packages / lang_packages (still readable: the hook runs before DELETE FROM
// hosts) and written to pkg_changes. A list that is truncated, stale or
// unknown opens a gap (host_events gap_inventory) instead of a diff; the old
// list is copied to pkg_last_good and the recovery diff runs against that copy.
//
// Deviations from the design text:
//   - A host that disappears also opens a gap per stream (copy of its list in
//     pkg_last_good): ReplaceSnapshot deletes its rows, so without the copy the
//     return could not be diffed exactly.
//   - pkg_at is written together with the hashes (when a list is recorded); the
//     window start of a diff is the packages_at of the old hosts row.
//
// Churn limit (the package list is chosen by the monitored host): a host with
// MaxPkgChangesPerHostDay or more change rows on the current day gets no further
// diff that day. Its next changed list opens an inventory gap (with a churn_limit
// event, once per stream and day) and the first list of the next day closes the
// gap with the net diff against the last recorded list. So the state at the start
// and at the end of each gap is exact, and only the steps between are merged. A
// diff that starts below the limit is always written in full, so one host writes
// at most the limit plus one list diff per day. The reboot and OS events have
// their own daily limit (stateEvent).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"
	"sort"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// histRunSlack extends the end of a run (task finished) by one poll interval.
const histRunSlack = 5 * time.Minute

const (
	histStreamOS   = EcoOS // also pkg_changes.kind and pkg_last_good.kind of the OS packages
	histStreamLang = "lang"
)

type histPkgKey struct{ kind, name, arch string }

type histPkgVal struct{ version, source string }

type histPkgSet map[histPkgKey]histPkgVal

// histHashWriter feeds fields into a sha256 through a reusable buffer.
type histHashWriter struct {
	h   hash.Hash
	buf []byte
}

func newHistHash() *histHashWriter {
	return &histHashWriter{h: sha256.New(), buf: make([]byte, 0, 1<<16)}
}

func (w *histHashWriter) fields(fs ...string) {
	for _, f := range fs {
		w.buf = append(w.buf, f...)
		w.buf = append(w.buf, 0)
	}
	w.buf = append(w.buf, 0xff)
	if len(w.buf) > 1<<15 {
		_, _ = w.h.Write(w.buf)
		w.buf = w.buf[:0]
	}
}

func (w *histHashWriter) done() string {
	_, _ = w.h.Write(w.buf)
	return hex.EncodeToString(w.h.Sum(nil)[:16])
}

func histPkgHash(pkgs []inventory.Package) string {
	w := newHistHash()
	for i := range pkgs {
		p := &pkgs[i]
		w.fields(p.Name, p.Arch, p.Version, p.SourceName)
	}
	return w.done()
}

func histLangHash(pkgs []inventory.LangPackage) string {
	w := newHistHash()
	for i := range pkgs {
		p := &pkgs[i]
		w.fields(p.Ecosystem, p.Name, p.Version)
	}
	return w.done()
}

// histContainerHash is the ctr_hash of a container list: identity (name, image
// reference, digest) only, so a state flap is no deployment change. The
// container hook (H4) compares it with CtrHash of the old hist_hosts row
// (histHostDelta.Old), which is what this hook overwrites.
func histContainerHash(cs []inventory.Container) string {
	w := newHistHash()
	for i := range cs {
		c := &cs[i]
		w.fields(c.Name, c.ImageRef, c.ImageDigest)
	}
	return w.done()
}

func histDebSet(pkgs []inventory.Package) histPkgSet {
	m := make(histPkgSet, len(pkgs))
	for _, p := range pkgs {
		m[histPkgKey{histStreamOS, p.Name, p.Arch}] = histPkgVal{p.Version, p.SourceName}
	}
	return m
}

// histLangSet collapses several versions of one package (several paths) to a
// sorted, comma separated version string.
func histLangSet(pkgs []inventory.LangPackage) histPkgSet {
	vers := make(map[histPkgKey][]string, len(pkgs))
	for _, p := range pkgs {
		k := histPkgKey{p.Ecosystem, p.Name, ""}
		if !containsStr(vers[k], p.Version) {
			vers[k] = append(vers[k], p.Version)
		}
	}
	m := make(histPkgSet, len(vers))
	for k, v := range vers {
		sort.Strings(v)
		m[k] = histPkgVal{strings.Join(v, ","), ""}
	}
	return m
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

type histPkgChange struct {
	histPkgKey
	oldV, newV, source string
}

// histDiff lists the differences between two package sets, sorted by key.
func histDiff(old, cur histPkgSet) []histPkgChange {
	var out []histPkgChange
	for k, nv := range cur {
		ov, ok := old[k]
		switch {
		case !ok:
			out = append(out, histPkgChange{k, "", nv.version, nv.source})
		case ov.version != nv.version:
			out = append(out, histPkgChange{k, ov.version, nv.version, nv.source})
		}
	}
	for k, ov := range old {
		if _, ok := cur[k]; !ok {
			out = append(out, histPkgChange{k, ov.version, "", ov.source})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].histPkgKey, out[j].histPkgKey
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.arch < b.arch
	})
	return out
}

type histGap struct {
	id   int64
	last int64 // window start of the recovery diff
}

type histHostMeta struct {
	reboot   sql.NullBool
	osPretty string
	pkgClock int64 // packages_at of the old hosts row, 0 = unknown
	updated  int64 // updated_at of the old hosts row: the previous snapshot, 0 = unknown
}

// histPkgHook is the state of one histOnSnapshot run.
type histPkgHook struct {
	s    *Store
	ctx  context.Context
	tx   *sql.Tx
	at   int64
	day  int64
	gaps map[int64]map[string]histGap
	meta map[string]histHostMeta
	ins  *sql.Stmt
}

// histHostWork is the mutable hist_hosts part of one host during the hook.
type histHostWork struct {
	id       int64
	oldName  string // name of the old hosts rows
	name     string
	pkgHash  string
	langHash string
	ctrHash  string
	pkgAt    int64
	gapSince sql.NullInt64
	dirty    bool
}

func (w *histHostWork) setGapSince(h *histPkgHook) {
	open := len(h.gaps[w.id]) > 0
	switch {
	case open && !w.gapSince.Valid:
		w.gapSince = sql.NullInt64{Int64: h.at, Valid: true}
		w.dirty = true
	case !open && w.gapSince.Valid:
		w.gapSince = sql.NullInt64{}
		w.dirty = true
	}
}

// histOnSnapshot is the history hook of ReplaceSnapshot. It is called once,
// inside the transaction, after the dimension upkeep and before DELETE FROM
// hosts. It returns at once while history is disabled.
func (s *Store) histOnSnapshot(ctx context.Context, tx *sql.Tx, d *histSnapshotDelta) error {
	if !s.hist.Enabled || d == nil {
		return nil
	}
	h := &histPkgHook{s: s, ctx: ctx, tx: tx, at: d.At, day: histDay(d.At),
		gaps: map[int64]map[string]histGap{}, meta: map[string]histHostMeta{}}
	defer func() {
		if h.ins != nil {
			_ = h.ins.Close()
		}
	}()
	if err := h.load(); err != nil {
		return err
	}
	for i := range d.Hosts {
		if err := h.host(&d.Hosts[i]); err != nil {
			return err
		}
	}
	for i := range d.Gone {
		if err := h.gone(&d.Gone[i]); err != nil {
			return err
		}
	}
	return nil
}

func (h *histPkgHook) load() error {
	type gapRow struct {
		id, host int64
		stream   string
		last     string
	}
	gaps, err := queryAllTx(h.ctx, h.tx,
		`SELECT id, host_id, a, b FROM host_events WHERE kind='gap_inventory' AND until_at IS NULL AND kind LIKE 'gap_%'`,
		func(r *sql.Rows, v *gapRow) error { return r.Scan(&v.id, &v.host, &v.stream, &v.last) })
	if err != nil {
		return err
	}
	for _, g := range gaps {
		if h.gaps[g.host] == nil {
			h.gaps[g.host] = map[string]histGap{}
		}
		last, _ := strconv.ParseInt(g.last, 10, 64)
		h.gaps[g.host][g.stream] = histGap{g.id, last}
	}
	type metaRow struct {
		name    string
		meta    histHostMeta
		clock   string
		updated string
	}
	rows, err := queryAllTx(h.ctx, h.tx, `SELECT name, reboot_required, os_pretty, packages_at, updated_at FROM hosts`,
		func(r *sql.Rows, v *metaRow) error {
			return r.Scan(&v.name, &v.meta.reboot, &v.meta.osPretty, &v.clock, &v.updated)
		})
	if err != nil {
		return err
	}
	for _, m := range rows {
		if t, err := time.Parse(time.RFC3339Nano, m.clock); err == nil {
			m.meta.pkgClock = t.Unix()
		}
		if t, err := time.Parse(time.RFC3339Nano, m.updated); err == nil {
			m.meta.updated = t.Unix()
		}
		h.meta[m.name] = m.meta
	}
	return nil
}

func (h *histPkgHook) event(hostID int64, kind, a, b string) (int64, error) {
	res, err := h.tx.ExecContext(h.ctx, `INSERT INTO host_events(host_id, at, kind, a, b) VALUES (?,?,?,?,?)`, hostID, h.at, kind, a, b)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func isDpkgKey(k string) bool { return strings.HasSuffix(k, ".dpkg") }
func isLangKey(k string) bool { return strings.HasSuffix(k, ".lang") }

func hasKey(ks []string, f func(string) bool) bool {
	for _, k := range ks {
		if f(k) {
			return true
		}
	}
	return false
}

func (h *histPkgHook) host(hd *histHostDelta) error {
	n := hd.New
	w := &histHostWork{id: hd.ID, name: n.Name, oldName: n.Name}
	if o := hd.Old; o != nil {
		w.oldName = o.Name
		w.pkgHash, w.langHash, w.ctrHash, w.pkgAt, w.gapSince = o.PkgHash, o.LangHash, o.CtrHash, o.PkgAt, o.PkgGapSince
		if hd.Renamed {
			if _, err := h.event(hd.ID, "renamed", o.Name, n.Name); err != nil {
				return err
			}
		}
		if hd.TenantMoved {
			if _, err := h.event(hd.ID, "tenant", o.TenantID, n.TenantID); err != nil {
				return err
			}
		}
		if hd.Returned {
			if _, err := h.event(hd.ID, "returned", "", ""); err != nil {
				return err
			}
		}
		if err := h.hostFacts(hd, w); err != nil {
			return err
		}
	}
	at := n.PackagesAt.Unix()
	if n.PackagesAt.IsZero() {
		at = h.at
	}
	// OS package stream
	debGood := !hasKey(n.Truncated, isDpkgKey) && !hasKey(n.Stale, isDpkgKey)
	var debHash string
	if debGood {
		debHash = histPkgHash(n.Packages)
	}
	if err := h.stream(w, histStreamOS, debGood, func() histPkgSet { return histDebSet(n.Packages) }, debHash, at); err != nil {
		return err
	}
	// lang stream
	langGood := n.Lang != nil && !n.Lang.Truncated && !hasKey(n.Truncated, isLangKey) && !hasKey(n.Stale, isLangKey)
	var langHash string
	if langGood {
		langHash = histLangHash(n.Lang.Packages)
	}
	if err := h.stream(w, histStreamLang, langGood, func() histPkgSet { return histLangSet(n.Lang.Packages) }, langHash, at); err != nil {
		return err
	}
	// containers: the deployment rows (history_image.go) are written only when
	// the hash differs, or when the host is back after its deployments were swept
	if n.ContainersKnown {
		ch := histContainerHash(n.Containers)
		returned := hd.Old != nil && hd.Returned
		// A host whose hash is already stored but that lacks the deployment of a
		// container with a known digest (the hash was written by a build before the
		// container hook existed, or the rows were swept) is synced like a new one:
		// the rows are a baseline (from_after = 0), not an event.
		healing := false
		if ch == w.ctrHash && !returned && hd.Old != nil {
			var err error
			if healing, err = h.missingDeploys(w.id, n.Containers); err != nil {
				return err
			}
		}
		if ch != w.ctrHash || returned || healing {
			prevGood := h.meta[w.oldName].updated
			if prevGood <= 0 && hd.Old != nil {
				prevGood = hd.Old.FirstSeen
			}
			if err := h.s.histSyncDeployments(h.ctx, h.tx, w.id, n.Containers, h.at, prevGood, (w.ctrHash == "" && !returned) || healing); err != nil {
				return err
			}
		}
		if ch != w.ctrHash {
			w.ctrHash, w.dirty = ch, true
		}
	}
	w.setGapSince(h)
	if w.dirty {
		_, err := h.tx.ExecContext(h.ctx,
			`UPDATE hist_hosts SET pkg_hash=?, lang_hash=?, ctr_hash=?, pkg_at=?, pkg_gap_since=? WHERE id=?`,
			w.pkgHash, w.langHash, w.ctrHash, w.pkgAt, w.gapSince, w.id)
		return err
	}
	return nil
}

// missingDeploys reports whether a container of the list that has an image
// digest has no open container_deploy row of that digest on the host.
func (h *histPkgHook) missingDeploys(hostID int64, cs []inventory.Container) (bool, error) {
	want := map[string][]string{} // a name listed twice has several digests; an open deployment of any of them is right
	for _, c := range cs {
		if c.ImageDigest != "" {
			want[c.Name] = append(want[c.Name], c.ImageDigest)
		}
	}
	if len(want) == 0 {
		return false, nil
	}
	type openRow struct{ name, digest string }
	open, err := queryAllTx(h.ctx, h.tx, `SELECT x.container, d.digest FROM container_deploy x JOIN hist_digests d ON d.id = x.digest_id WHERE x.host_id = ? AND x.to_at IS NULL`,
		func(r *sql.Rows, v *openRow) error { return r.Scan(&v.name, &v.digest) }, hostID)
	if err != nil {
		return false, err
	}
	have := make(map[string]string, len(open))
	for _, o := range open {
		have[o.name] = o.digest
	}
	for n, ds := range want {
		if !containsStr(ds, have[n]) {
			return true, nil
		}
	}
	return false, nil
}

// hostFacts writes the reboot-flag and OS version events of a known host.
func (h *histPkgHook) hostFacts(hd *histHostDelta, w *histHostWork) error {
	m, ok := h.meta[hd.Old.Name]
	if !ok {
		return nil
	}
	n := hd.New
	if n.RebootRequired != nil && m.reboot.Valid && *n.RebootRequired != m.reboot.Bool {
		k := "reboot_off"
		if *n.RebootRequired {
			k = "reboot_on"
		}
		if err := h.stateEvent(w.id, k, "", "", "reboot_on", "reboot_off"); err != nil {
			return err
		}
	}
	if m.osPretty != "" && n.OS.Pretty != "" && m.osPretty != n.OS.Pretty {
		if err := h.stateEvent(w.id, "os", m.osPretty, n.OS.Pretty, "os", "os"); err != nil {
			return err
		}
	}
	return nil
}

// stateEvent writes a reboot or OS event under the daily churn limit. Below
// MaxStateEventsPerHostDay events of the host on the current day it adds a row.
// At the limit it moves the last event of the same group (the kinds g1 and g2)
// of the day to this time, kind and new value, so the
// first value (a) and the last state of the day stay correct, and it writes one
// churn_limit event (a = "state") per host and day.
func (h *histPkgHook) stateEvent(hostID int64, kind, a, b, g1, g2 string) error {
	start := h.day * 86400
	var n int
	if err := h.tx.QueryRowContext(h.ctx, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND at>=? AND kind IN ('reboot_on','reboot_off','os')`,
		hostID, start).Scan(&n); err != nil {
		return err
	}
	if n < h.s.hist.MaxStateEventsPerHostDay {
		_, err := h.event(hostID, kind, a, b)
		return err
	}
	res, err := h.tx.ExecContext(h.ctx, `UPDATE host_events SET at=?, kind=?, b=? WHERE id=(SELECT id FROM host_events WHERE host_id=? AND at>=? AND kind IN (?, ?) ORDER BY at DESC, id DESC LIMIT 1)`,
		h.at, kind, b, hostID, start, g1, g2)
	if err != nil {
		return err
	}
	if k, err := res.RowsAffected(); err != nil {
		return err
	} else if k == 0 {
		// the other group used up the limit: the first event of this group is a row
		if _, err := h.event(hostID, kind, a, b); err != nil {
			return err
		}
	}
	var flagged int
	if err := h.tx.QueryRowContext(h.ctx, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND at>=? AND kind='churn_limit' AND a='state'`,
		hostID, start).Scan(&flagged); err != nil || flagged > 0 {
		return err
	}
	_, err = h.event(hostID, "churn_limit", "state", strconv.Itoa(n))
	return err
}

// stream handles one list of one host: baseline, no change, diff, gap open or
// gap recovery. mk builds the incoming set; it runs only when the set is needed
// (the hash differs, or a baseline or recovery is written).
func (h *histPkgHook) stream(w *histHostWork, stream string, good bool, mk func() histPkgSet, hash string, at int64) error {
	oldHash := &w.pkgHash
	if stream == histStreamLang {
		oldHash = &w.langHash
	}
	gp, inGap := h.gaps[w.id][stream]
	if !good {
		// A lang list that never existed is not a gap; an unknown dpkg list always is.
		if inGap || (*oldHash == "" && stream == histStreamLang) {
			return nil
		}
		return h.openGap(w, stream, *oldHash != "")
	}
	record := func() {
		*oldHash, w.pkgAt, w.dirty = hash, at, true
	}
	if !inGap && *oldHash == hash {
		return nil
	}
	if *oldHash != "" {
		// a diff or a gap recovery follows: apply the daily churn limit
		used, err := h.pkgChangesToday(w.id)
		if err != nil {
			return err
		}
		if used >= h.s.hist.MaxPkgChangesPerHostDay {
			if inGap {
				return nil // stay in the gap until the next day
			}
			if err := h.openGap(w, stream, true); err != nil {
				return err
			}
			_, err := h.event(w.id, "churn_limit", stream, strconv.Itoa(used))
			return err
		}
	}
	cur := mk()
	switch {
	case inGap:
		if *oldHash != "" {
			base, err := h.readLastGood(w.id, stream)
			if err != nil {
				return err
			}
			if len(base) == 0 && len(cur) > 0 {
				// The copy of the last good list is gone (the gone sweeper deletes it
				// for a host that stayed away past the grace period). A diff against
				// nothing would log every package as installed: record a new baseline.
				if err := h.baseline(w, stream, len(cur)); err != nil {
					return err
				}
			} else if err := h.writeChanges(w, histDiff(base, cur), gp.last, at, 1); err != nil {
				return err
			}
		} else if err := h.baseline(w, stream, len(cur)); err != nil {
			return err
		}
		if _, err := h.tx.ExecContext(h.ctx, `DELETE FROM pkg_last_good WHERE host_id=? AND (kind = 'os') = ?`, w.id, stream == histStreamOS); err != nil {
			return err
		}
		if _, err := h.tx.ExecContext(h.ctx, `UPDATE host_events SET until_at=? WHERE id=?`, h.at, gp.id); err != nil {
			return err
		}
		delete(h.gaps[w.id], stream)
		if len(h.gaps[w.id]) == 0 {
			delete(h.gaps, w.id)
		}
		record()
	case *oldHash == "":
		if err := h.baseline(w, stream, len(cur)); err != nil {
			return err
		}
		record()
	default:
		base, err := h.readOld(w.oldName, stream)
		if err != nil {
			return err
		}
		from := h.meta[w.oldName].pkgClock
		if from <= 0 {
			from = w.pkgAt
		}
		if from <= 0 {
			from = h.at
		}
		if err := h.writeChanges(w, histDiff(base, cur), from, at, 0); err != nil {
			return err
		}
		record()
	}
	return nil
}

// openGap opens an inventory gap of the stream. With keep, the stream's old list
// (still in the tables) is copied to pkg_last_good for the recovery diff.
func (h *histPkgHook) openGap(w *histHostWork, stream string, keep bool) error {
	last := w.pkgAt
	if c := h.meta[w.oldName].pkgClock; c > 0 {
		last = c
	}
	if keep {
		if err := h.copyLastGood(w, stream); err != nil {
			return err
		}
	}
	id, err := h.event(w.id, "gap_inventory", stream, strconv.FormatInt(last, 10))
	if err != nil {
		return err
	}
	if h.gaps[w.id] == nil {
		h.gaps[w.id] = map[string]histGap{}
	}
	h.gaps[w.id][stream] = histGap{id, last}
	return nil
}

// pkgChangesToday is the number of pkg_changes rows of the host on the current day.
func (h *histPkgHook) pkgChangesToday(hostID int64) (int, error) {
	var n int
	err := h.tx.QueryRowContext(h.ctx, `SELECT COALESCE((SELECT pkg_changed FROM daily_host_activity WHERE day=? AND host_id=?), 0)`, h.day, hostID).Scan(&n)
	return n, err
}

// The pkg_last_good rows of the lang stream are every kind that is not os
// (pypi, npm, composer): the queries above test (kind = 'os') against the stream.

func (h *histPkgHook) baseline(w *histHostWork, stream string, count int) error {
	_, err := h.event(w.id, "baseline", stream, strconv.Itoa(count))
	return err
}

// readOld reads the stream's old rows of a host from the current tables.
func (h *histPkgHook) readOld(name, stream string) (histPkgSet, error) {
	m := histPkgSet{}
	if stream == histStreamOS {
		rows, err := h.tx.QueryContext(h.ctx, `SELECT name, arch, version, source_name FROM packages WHERE host=?`, name)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			k := histPkgKey{kind: histStreamOS}
			var v histPkgVal
			if err := rows.Scan(&k.name, &k.arch, &v.version, &v.source); err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, rows.Err()
	}
	lp, err := queryAllTx(h.ctx, h.tx, `SELECT ecosystem, name, version, path, count FROM lang_packages WHERE host=?`,
		func(r *sql.Rows, p *inventory.LangPackage) error {
			return r.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.Path, &p.Count)
		}, name)
	if err != nil {
		return nil, err
	}
	return histLangSet(lp), nil
}

func (h *histPkgHook) readLastGood(id int64, stream string) (histPkgSet, error) {
	rows, err := h.tx.QueryContext(h.ctx,
		`SELECT kind, name, arch, version, source_name FROM pkg_last_good WHERE host_id=? AND (kind = 'os') = ?`, id, stream == histStreamOS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	m := histPkgSet{}
	for rows.Next() {
		var k histPkgKey
		var v histPkgVal
		if err := rows.Scan(&k.kind, &k.name, &k.arch, &v.version, &v.source); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// copyLastGood saves the stream's old list of the host (still in the tables).
func (h *histPkgHook) copyLastGood(w *histHostWork, stream string) error {
	if stream == histStreamOS {
		_, err := h.tx.ExecContext(h.ctx,
			`INSERT OR REPLACE INTO pkg_last_good(host_id, kind, name, arch, version, source_name) SELECT ?, 'os', name, arch, version, source_name FROM packages WHERE host=?`,
			w.id, w.oldName)
		return err
	}
	old, err := h.readOld(w.oldName, stream)
	if err != nil {
		return err
	}
	for k, v := range old {
		if _, err := h.tx.ExecContext(h.ctx,
			`INSERT OR REPLACE INTO pkg_last_good(host_id, kind, name, arch, version, source_name) VALUES (?,?,?,?,?,?)`,
			w.id, k.kind, k.name, k.arch, v.version, v.source); err != nil {
			return err
		}
	}
	return nil
}

// gone handles a host that is missing from the snapshot: one gone event, and a
// gap per stream so that its return can be diffed (its rows are deleted now).
func (h *histPkgHook) gone(g *histHost) error {
	if _, err := h.event(g.ID, "gone", "", ""); err != nil {
		return err
	}
	w := &histHostWork{id: g.ID, oldName: g.Name, name: g.Name, pkgHash: g.PkgHash, langHash: g.LangHash,
		ctrHash: g.CtrHash, pkgAt: g.PkgAt, gapSince: g.PkgGapSince}
	for _, st := range []string{histStreamOS, histStreamLang} {
		if err := h.stream(w, st, false, nil, "", 0); err != nil {
			return err
		}
	}
	w.setGapSince(h)
	if w.dirty {
		_, err := h.tx.ExecContext(h.ctx, `UPDATE hist_hosts SET pkg_gap_since=? WHERE id=?`, w.gapSince, g.ID)
		return err
	}
	return nil
}

// writeChanges inserts pkg_changes rows for a diff and bumps the day counter.
func (h *histPkgHook) writeChanges(w *histHostWork, ch []histPkgChange, from, to int64, afterGap int) error {
	if len(ch) == 0 {
		return nil
	}
	if from > to {
		from = to
	}
	if h.ins == nil {
		st, err := h.tx.PrepareContext(h.ctx, `INSERT INTO pkg_changes(host_id, kind, name, arch, source_name, old_version, new_version, observed_at, window_from, window_to, approval_id, link, after_gap) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		h.ins = st
	}
	ap, targets, err := h.runLink(w, from, to)
	if err != nil {
		return err
	}
	for _, c := range ch {
		link, id := 0, int64(0)
		if ap != 0 {
			link, id = 1, ap
			if targets[c.name] || (c.source != "" && targets[c.source]) {
				link = 2
			}
		}
		if _, err := h.ins.ExecContext(h.ctx, w.id, c.kind, c.name, c.arch, c.source, c.oldV, c.newV, h.at, from, to, id, link, afterGap); err != nil {
			return err
		}
	}
	return bumpActivity(h.ctx, h.tx, h.day, w.id, "pkg_changed", len(ch))
}

// runLink finds the approval of the host whose run interval (creation to task
// finished plus one poll interval) overlaps the window, and the package names
// of its proposal targets.
func (h *histPkgHook) runLink(w *histHostWork, from, to int64) (int64, map[string]bool, error) {
	type row struct {
		id       int64
		created  string
		finished string
		status   string
		prop     int64
	}
	rows, err := queryAllTx(h.ctx, h.tx,
		`SELECT a.id, a.created_at, COALESCE(p.task_finished_at,''), a.status, COALESCE(p.id,0)
		 FROM approvals a LEFT JOIN proposal_list p ON p.approval_id=a.id
		 WHERE a.host IN (?,?) ORDER BY a.id DESC LIMIT 20`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.created, &v.finished, &v.status, &v.prop) },
		w.name, w.oldName)
	if err != nil {
		return 0, nil, err
	}
	for _, r := range rows {
		start, err := time.Parse(time.RFC3339Nano, r.created)
		if err != nil {
			continue
		}
		end := start.Add(time.Hour)
		if r.finished != "" {
			if t, err := time.Parse(time.RFC3339Nano, r.finished); err == nil {
				end = t.Add(histRunSlack)
			}
		} else if r.prop != 0 && r.status == "started" {
			end = time.Unix(to, 0).Add(histRunSlack) // still running
		}
		if start.Unix() > to || end.Unix() < from {
			continue
		}
		targets := map[string]bool{}
		if r.prop != 0 {
			var js string
			if err := h.tx.QueryRowContext(h.ctx, `SELECT targets FROM proposals WHERE id=?`, r.prop).Scan(&js); err == nil {
				var ts []ProposalTarget
				if json.Unmarshal([]byte(js), &ts) == nil {
					for _, t := range ts {
						targets[t.Pkg] = true
					}
				}
			}
		}
		return r.id, targets, nil
	}
	return 0, nil, nil
}
