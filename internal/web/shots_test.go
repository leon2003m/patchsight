package web

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// TestUIShots renders the main pages with fixture data into PW_SHOTS=<dir>:
// <name>.html (light) and <name>-dark.html, next to a copy of static/. Open them
// in a browser (file://) or screenshot them headless. Skipped without PW_SHOTS.
func TestUIShots(t *testing.T) {
	dir := os.Getenv("PW_SHOTS")
	if dir == "" {
		t.Skip("set PW_SHOTS=<dir> to write page snapshots")
	}
	writeSnapshots(t, dir, 14)
}

// writeSnapshots renders the main pages of a small fixture fleet into dir (see
// TestUIShots) and returns the page names.
func writeSnapshots(t *testing.T, dir string, hosts int) []string {
	t.Helper()
	cfg := perffix.Small()
	cfg.Hosts = hosts
	cfg.MinFind, cfg.MaxFind = 20, 60
	st, fl := perfStore(t, cfg)
	seedShotHistory(t, perfDBPath)
	seedShotOverdue(t, st, perfDBPath)
	e := perfServer(t, st)
	e.srv.sla = &[store.SLATiers]int{7, 30, 90} // the overdue page and the overdue parts of the other pages are shot too
	e.srv.updateCheck = true                    // the application updates page lists the detected applications of seedShotApps
	e.h = e.srv.Handler()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// static copy with relative URLs so the pages work from file://
	err := fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out := filepath.Join(dir, p)
		if d.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, err := fs.ReadFile(staticFS, p)
		if err != nil {
			return err
		}
		if strings.HasSuffix(p, ".css") {
			b = []byte(strings.ReplaceAll(string(b), `url("/static/`, `url("`))
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	// KEV data, so the KEV page of To fix lists a CVE
	if err := st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: fl.SampleCVE, DateAdded: "2026-11-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	seedShotHostFacts(t, st, fl.SampleHostWithImages)
	seedShotApps(t, st, fl.SampleHostWithImages)
	seedCrypto(t, st, fl.SampleHostWithImages)
	seedFirmwareShots(t, st, fl.SampleHostWithImages)
	pages := map[string]string{
		"hosts":                 "/hosts",
		"vulns":                 "/vulns",
		"packages":              "/packages",
		"packages-q":            "/packages?q=lib",
		"containers":            "/containers",
		"app-updates":           "/app-updates",
		"proposals":             "/proposals",
		"assets":                "/assets",
		"host":                  "/hosts/" + fl.SampleHostWithImages,
		"host-vulns":            "/hosts/" + fl.SampleHostWithImages + "/vulns",
		"host-software":         "/hosts/" + fl.SampleHostWithImages + "/software",
		"host-containers":       "/hosts/" + fl.SampleHostWithImages + "/containers",
		"host-facts":            "/hosts/" + fl.SampleHostWithImages + "/facts",
		"assess":                "/vulns/assess?cve=" + url.QueryEscape(fl.SampleCVE),
		"vulns-drill":           "/vulns?severity=CRITICAL",
		"vulns-host":            "/vulns?host=" + url.QueryEscape(fl.SampleHostWithImages),
		"proposal":              "/proposals/" + strconv.FormatInt(fl.SampleProposal, 10),
		"approvals":             "/approvals",
		"history":               "/history",
		"cve-timeline":          "/cves/" + url.PathEscape(fl.SampleCVE) + "/timeline",
		"package":               "/package?kind=dpkg&name=" + url.QueryEscape("libpkg0006"),
		"package-history":       "/package/history?name=" + url.QueryEscape("libpkg0006"),
		"history-day":           "/history/day",
		"history-changes":       "/history/changes",
		"history-trends":        "/history/trends",
		"host-history":          "/hosts/" + fl.SampleHostWithImages + "/history",
		"vulns-filtered":        "/vulns?severity=CRITICAL&fix=available",
		"vulns-findings":        "/vulns?view=findings",
		"cve":                   "/cves/" + url.PathEscape(fl.SampleCVE),
		"start":                 "/",
		"crypto":                "/cryptography",
		"crypto-plaintext":      fmt.Sprintf("/cryptography/endpoints/%d", cryptoEndpointID(t, st, "host-f.example.test", 25)),
		"crypto-filtered":       "/cryptography?category=pubkey&algorithm=rsa",
		"crypto-endpoint":       fmt.Sprintf("/cryptography/endpoints/%d", cryptoEndpointID(t, st, "host-c.example.test", 22)),
		"firmware":              "/firmware",
		"firmware-filtered":     "/firmware?vendor=dell&sort=version&dir=desc",
		"fix":                   "/fix",
		"fix-kev":               "/fix/kev",
		"unmanaged":             "/unmanaged",
		"overdue":               "/fix/overdue",
		"overdue-images":        "/fix/overdue?source=images",
		"overdue-tier":          "/fix/overdue?tier=0&sort=due&dir=desc&per=25",
		"overdue-host":          "/fix/overdue?host=" + url.QueryEscape(fl.SampleHostWithImages),
		"host-history-pkgs":     "/hosts/" + fl.SampleHostWithImages + "/history?view=pkgs",
		"host-history-findings": "/hosts/" + fl.SampleHostWithImages + "/history?view=findings",
		"host-history-events":   "/hosts/" + fl.SampleHostWithImages + "/history?view=events",
	}
	// the crypto library list and the drill-down of its first row
	pages["crypto-libs"] = "/cryptography/libraries"
	if m := regexp.MustCompile(`href="(/cryptography/library\?[^"]+)"`).FindStringSubmatch(do(e, "GET", "/cryptography/libraries", hdr("a@x", "patchsight-admin"), nil).Body.String()); m != nil {
		pages["crypto-lib"] = html.UnescapeString(m[1])
	}
	var names []string
	for name, p := range pages {
		names = append(names, name)
		w := do(e, "GET", p, hdr("a@x", "patchsight-admin"), nil)
		if w.Code != 200 {
			t.Errorf("%s: status %d", p, w.Code)
			continue
		}
		html := strings.ReplaceAll(w.Body.String(), `"/static/`, `"static/`)
		if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(html), 0o644); err != nil {
			t.Fatal(err)
		}
		dark := strings.Replace(html, `<html lang="en">`, `<html lang="en" data-theme="dark">`, 1)
		if err := os.WriteFile(filepath.Join(dir, name+"-dark.html"), []byte(dark), 0o644); err != nil {
			t.Fatal(err)
		}
		// panel variants render with the look cookie, so the Look switch shows Panel as active
		pw := do(e, "GET", p, hdr("a@x", "patchsight-admin"), nil, &http.Cookie{Name: skinCookie, Value: "panel"})
		panel := strings.ReplaceAll(pw.Body.String(), `"/static/`, `"static/`)
		const root = `<html lang="en" data-skin="panel">`
		for suffix, attrs := range map[string]string{"-panel": ``, "-panel-dark": ` data-theme="dark"`, "-panel-grey": ` data-theme="grey"`,
			"-panel-classic-grey": ` data-theme="grey" data-palette="classic"`, "-panel-classic": ` data-palette="classic"`, "-panel-classic-dark": ` data-theme="dark" data-palette="classic"`} {
			h := strings.Replace(panel, root, `<html lang="en"`+attrs+` data-skin="panel">`, 1)
			if err := os.WriteFile(filepath.Join(dir, name+suffix+".html"), []byte(h), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if classicShots[name] {
			classic := strings.Replace(html, `<html lang="en">`, `<html lang="en" data-palette="classic">`, 1)
			classicDark := strings.Replace(html, `<html lang="en">`, `<html lang="en" data-theme="dark" data-palette="classic">`, 1)
			for suffix, h := range map[string]string{"-classic": classic, "-classic-dark": classicDark} {
				if err := os.WriteFile(filepath.Join(dir, name+suffix+".html"), []byte(h), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	seedShotShort(t, perfDBPath)
	for name, p := range map[string]string{"history-short": "/history", "history-trends-short": "/history/trends", "host-history-short": "/hosts/" + fl.SampleHostWithImages + "/history"} {
		names = append(names, name)
		w := do(e, "GET", p, hdr("a@x", "patchsight-admin"), nil)
		if w.Code != 200 {
			t.Errorf("%s: status %d", p, w.Code)
			continue
		}
		html := strings.ReplaceAll(w.Body.String(), `"/static/`, `"static/`)
		for suffix, h := range map[string]string{"": html, "-dark": strings.Replace(html, `<html lang="en">`, `<html lang="en" data-theme="dark">`, 1)} {
			if err := os.WriteFile(filepath.Join(dir, name+suffix+".html"), []byte(h), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return names
}

// seedShotApps gives the shot host two automatically detected applications, one with a security release and
// one with a feature release.
func seedShotApps(t *testing.T, st *store.Store, host string) {
	t.Helper()
	ctx := context.Background()
	if err := st.RecordGitCheckouts(ctx, host, []inventory.GitCheckout{
		{Path: "/opt/mailcow-dockerized", Remote: "https://github.com/mailcow/mailcow-dockerized", Head: "abcdef0", Describe: "2024.8.1"},
		{Path: "/opt/netbox", Remote: "https://github.com/netbox-community/netbox", Head: "abcdef1", Describe: "v4.1.0"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for repo, latest := range map[string]string{"mailcow/mailcow-dockerized": "2024.8.2", "netbox-community/netbox": "v4.2.0"} {
		if err := st.SaveRelease(ctx, repo, latest, "release"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.SyncReleaseNotes(ctx, "mailcow/mailcow-dockerized", []store.NoteInput{{Version: "2024.8.2", Notes: "Security fix."}}); err != nil {
		t.Fatal(err)
	}
	notes, err := st.PendingReleaseNotes(ctx, 5, time.Now())
	if err != nil || len(notes) != 1 {
		t.Fatalf("shot release notes: %v %v", notes, err)
	}
	if err := st.SaveNotesAnalysis(ctx, notes[0].Repo, notes[0].Version, notes[0].Hash, store.ReleaseNote{Security: true, Summary: "Security fix.", Model: "m"}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// seedShotHostFacts gives the shot host two facts and one assessed finding, so the
// facts tab shows both tables.
func seedShotHostFacts(t *testing.T, st *store.Store, host string) {
	t.Helper()
	ctx := context.Background()
	for k, v := range map[string]string{"nginx.public": "true", "db.exposed_to_internet": "false"} {
		if _, err := st.SetFactScoped(ctx, store.AllScope, "admin@example.org", host, k, v, 0); err != nil {
			t.Fatal(err)
		}
	}
	// one image of the sample host left the registry: the "not in registry" state
	if d, _, err := st.GetHost(ctx, host); err == nil {
		for _, v := range d.ContainerViews {
			if v.ImageDigest != "" && v.ScanRef != "" {
				if err := st.SaveImageScanFailure(ctx, v.ImageDigest, v.ScanRef, store.NotInRegistryPrefix+": Harbor blocked the pull by policy and has no artifact for this digest"); err != nil {
					t.Fatal(err)
				}
				break
			}
		}
	}
	l, err := st.ListCombinedScoped(ctx, store.AllScope, store.CombinedFilter{FindingFilter: store.FindingFilter{Host: host}, Location: store.LocHost}, 3)
	if err != nil || len(l.Findings) == 0 {
		t.Fatalf("shot host findings: %v", err)
	}
	if _, err := st.AssessScoped(ctx, store.AllScope, "perf@x", store.AssessInput{Host: host, VulnID: l.Findings[len(l.Findings)-1].VulnID,
		State: store.AssessNotAffected, Justification: "component_not_present", Note: "no Kerberos in use"}); err != nil {
		t.Fatal(err)
	}
}

// classicShots are the pages that are also written with the classic colour palette.
var classicShots = map[string]bool{"host": true, "host-vulns": true, "host-software": true, "host-containers": true, "host-facts": true, "host-history": true, "hosts": true, "vulns": true, "history": true, "history-trends": true, "cve": true, "start": true, "crypto": true, "crypto-endpoint": true}

// shotDays is the number of days of the shot history: nine weeks, so the week charts are drawn.
const shotDays = 64

// seedShotHistory replaces the fleet's daily counts with 64 snapshot days (a two
// day gap in the middle) in which one severity is in the thousands, one in the
// hundreds and critical in single digits, so the history charts show the layout
// problems of real data: wide y labels, many days, flat low lines.
func seedShotHistory(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`DELETE FROM daily_counts`); err != nil {
		t.Fatal(err)
	}
	today := time.Now().Unix() / 86400
	if _, err := db.Exec(`INSERT INTO history_state(k, v) VALUES ('recording_since', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, fmt.Sprint((today-int64(shotDays-1))*86400)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < shotDays; i++ {
		if i == 17 || i == 18 {
			continue
		}
		day := today - int64(shotDays-1-i)
		n := [5]int{i % 4, 700 + i*40 + (i%5)*90, 2500 + i*70 + (i%7)*150, 600 + (i%6)*50, 12 + i%3}
		for k, v := range n {
			if v == 0 {
				continue
			}
			if _, err := db.Exec(`INSERT INTO daily_counts(day, sc, loc, tier_rank, sevrank, hasfix, n) VALUES (?, '*', 0, ?, ?, 0, ?)`, day, k%4, k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	// opened and fixed per host and day, and act-now hosts per snapshot day
	var hostIDs []int64
	rows, err := db.Query(`SELECT id FROM hist_hosts ORDER BY id LIMIT 4`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		hostIDs = append(hostIDs, id)
	}
	_ = rows.Close()
	if _, err := db.Exec(`DELETE FROM daily_host_activity`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < shotDays; i++ {
		day := today - int64(shotDays-1-i)
		for j, h := range hostIDs {
			opened, fixed := 2+(i*7+j*3)%11, (i*13+j*5)%9
			if i%7 == 2 {
				fixed += 120 + (i%5)*30 // a patch day
			}
			if _, err := db.Exec(`INSERT INTO daily_host_activity(day, host_id, opened, fixed) VALUES (?,?,?,?)`, day, h, opened, fixed); err != nil {
				t.Fatal(err)
			}
			if i == 17 || i == 18 || (i+j)%5 == 0 {
				continue
			}
			if _, err := db.Exec(`INSERT OR REPLACE INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n) VALUES (?,?,0,0,0,0,1)`, day, h); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// seedShotShort cuts the shot history down to the last two weeks, so the pages
// show the numbers instead of charts.
func seedShotShort(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	cut := time.Now().Unix()/86400 - 13
	for _, q := range []string{`DELETE FROM daily_counts WHERE day < ?1`, `DELETE FROM daily_host_counts WHERE day < ?1`, `DELETE FROM daily_host_activity WHERE day < ?1`} {
		if _, err := db.Exec(q, cut); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE history_state SET v = ? WHERE k = 'recording_since'`, fmt.Sprint(cut*86400)); err != nil {
		t.Fatal(err)
	}
}

// seedShotOverdue makes the fixable lives of the fixture 100 days old, so every tier has overdue findings for the overdue pages.
func seedShotOverdue(t *testing.T, st *store.Store, path string) {
	t.Helper()
	st.SetHistory(store.HistoryOptions{Enabled: true}) // the fixture was built without a history: build the lives from its findings
	if err := st.HistoryBackfillLives(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := st.HistoryBackfillImages(context.Background()); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after, scan_ref, proven)
 SELECT h.id, c.name, d.id, c.image_ref, 1, 0, c.scan_ref, c.ref_ok FROM containers c JOIN hist_hosts h ON h.name=c.host JOIN hist_digests d ON d.digest=c.image_digest WHERE c.image_digest<>'' AND NOT EXISTS (SELECT 1 FROM container_deploy x WHERE x.host_id=h.id AND x.container=c.name)`); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Unix() - 100*86400
	for _, q := range []string{`UPDATE finding_life SET fix_at=?1, tier_at=?1 WHERE fix_at IS NOT NULL`, `UPDATE image_life SET fix_at=?1, tier_at=?1 WHERE fix_at IS NOT NULL`} {
		if _, err := db.Exec(q, at); err != nil {
			t.Fatal(err)
		}
	}
}
