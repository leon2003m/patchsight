package web

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/config"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

var tomlFence = regexp.MustCompile("(?s)<!-- example:([a-z-]+) -->\n```toml\n(.*?)```")

func loadSnippet(t *testing.T, toml string) []config.Asset {
	t.Helper()
	p := filepath.Join(t.TempDir(), "assets.toml")
	if err := os.WriteFile(p, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	as, err := config.LoadAssets(p, []string{"acme"}, true)
	if err != nil {
		t.Fatalf("loader rejects the snippet: %v\n%s", err, toml)
	}
	return as
}

func TestAssetsPageAddPanel(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	b := do(e.env, "GET", "/assets", uGAdmin, nil).Body.String()
	for _, s := range []string{`id="add-asset"`, "Add an asset", "assets_file", "Infra", `id="asset-gen"`, `id="asset-gen-copy"`,
		"EXTERNAL-ASSETS.md", "How to add an asset", `name="vendor"`, `name="itemKey"`, `data-ids="`, `data-tenants="`, `data-tenants-required="`, `role="status" aria-live="polite"><ul id="asset-gen-errors"`} {
		if !strings.Contains(b, s) {
			t.Errorf("add panel: %q missing", s)
		}
	}
	if strings.Contains(b, "<script>") {
		t.Error("inline script")
	}
	// the static example on the page is accepted by the real loader
	m := regexp.MustCompile(`(?s)<pre class="asset-toml" id="asset-example"[^>]*>(.*?)</pre>`).FindStringSubmatch(b)
	if m == nil {
		t.Fatal("example missing")
	}
	if as := loadSnippet(t, strings.NewReplacer("&#34;", `"`, "&lt;", "<").Replace(m[1])); len(as) != 1 || as[0].ID != "nas-office" {
		t.Errorf("example: %+v", as)
	}
	if !strings.Contains(do(e.env, "GET", "/hosts", uGAdmin, nil).Body.String(), "/static/assetadd.js") {
		t.Error("script not loaded by the layout")
	}
}

func TestAssetsDocExamplesParse(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../docs/EXTERNAL-ASSETS.md")
	if err != nil {
		t.Fatal(err)
	}
	ms := tomlFence.FindAllStringSubmatch(string(b), -1)
	if len(ms) < 2 {
		t.Fatalf("documented examples found: %d", len(ms))
	}
	for _, m := range ms {
		if as := loadSnippet(t, m[2]); len(as) != 1 {
			t.Errorf("%s: %d assets", m[1], len(as))
		}
	}
}

// The JS generator output is fed through the real loader (needs node).
func TestAssetsGeneratorOutputParses(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script := `global.window = {}; global.document = {readyState: "complete", getElementById: function () { return null; }};
require(process.argv[2]);
var b = window.PWAssetToml.build, out = [];
function add(v) { var r = b(v); if (r.errors.length) { console.error(r.errors.join(";")); process.exit(2); } out.push(r.toml); }
add({kind: "manual", name: "Office NAS", tenant: "acme", part: "a", vendor: "synology", product: "dsm", version: "7.2.1", owner: "it"});
add({kind: "zabbix", name: "Core \"FW\"", tenant: "acme", part: "o", vendor: "fortinet", product: "fortios", host: "fw-core", itemKey: "system.descr[sysDescr.0]", versionRe: "v(\\d+\\.\\d+\\.\\d+)", owner: "netops"});
add({kind: "saas", name: "CRM", id: "crm-saas", tenant: "acme", part: "a", vendor: "examplevendor", product: "crm"});
var bad = b({kind: "zabbix", name: "x", part: "a", vendor: "*", product: "p", host: "h", itemKey: "k", versionRe: "(a)(b)"});
if (bad.errors.length < 2) { console.error("bad input accepted"); process.exit(3); }
var bad2 = b({kind: "saas", name: "x", part: "a", vendor: "v", product: "p", version: "1\u007f"});
if (bad2.errors.length || /version/.test(bad2.toml)) { console.error("saas must ignore a hidden version: " + bad2.errors + bad2.toml); process.exit(3); }
function errs(v, c) { return b(v, c).errors.length; }
var z = {kind: "zabbix", name: "x", part: "a", vendor: "v", product: "p", host: "h", itemKey: "k"};
function zre(re) { var o = Object.assign({}, z); o.versionRe = re; return errs(o); }
if (zre("(?=a)(b)") === 0 || zre("(a)\\1") === 0 || zre("(?<!a)(b)") === 0) { console.error("lookaround or backreference accepted"); process.exit(3); }
if (zre("(?i)v(\\d+)") !== 0 || zre("(?P<v>\\d+)") !== 0) { console.error("RE2 syntax rejected"); process.exit(3); }
if (errs({kind: "saas", name: "bad\u007f", part: "a", vendor: "v", product: "p"}) === 0 || errs({kind: "saas", name: "bad\ud800", part: "a", vendor: "v", product: "p"}) === 0) { console.error("DEL or lone surrogate accepted"); process.exit(3); }
if (errs({kind: "saas", name: "ok \ud83d\ude00", part: "a", vendor: "v", product: "p"}) !== 0) { console.error("valid surrogate pair rejected"); process.exit(3); }
var sv = {kind: "saas", name: "x", part: "a", vendor: "v", product: "p"};
if (errs({kind: "saas", name: "x", id: "dup", part: "a", vendor: "v", product: "p"}, {ids: ["dup"]}) === 0) { console.error("duplicate id accepted"); process.exit(3); }
if (!/dup-2/.test(b({kind: "saas", name: "x", id: "dup", part: "a", vendor: "v", product: "p"}, {ids: ["dup"]}).errors.join())) { console.error("no suggestion"); process.exit(3); }
if (errs(Object.assign({tenant: "nope"}, sv), {tenants: ["acme"], tenantsRequired: true}) === 0 || errs(sv, {tenants: ["acme"], tenantsRequired: true}) === 0) { console.error("bad tenant accepted"); process.exit(3); }
if (errs(Object.assign({tenant: "acme"}, sv), {tenants: ["acme"], tenantsRequired: true}) !== 0) { console.error("good tenant rejected"); process.exit(3); }
var lc = b({kind: "saas", name: "x", part: "a", vendor: "Synology", product: "DSM"}).toml;
if (lc.indexOf("cpe:2.3:a:synology:dsm:") < 0) { console.error("CPE not lower case: " + lc); process.exit(3); }
process.stdout.write(out.join("\n"));`
	dir := t.TempDir()
	sp := filepath.Join(dir, "gen.js")
	if err := os.WriteFile(sp, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	js, _ := filepath.Abs("static/assetadd.js")
	out, err := exec.Command(node, sp, js).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	// ids of the first two come from the names: two distinct slugs, the third is explicit
	if as := loadSnippet(t, string(out)); len(as) != 3 {
		t.Errorf("assets: %d", len(as))
	}
}

func TestAssetsPageEmptyState(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if err := e.st.SyncAssets(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	b := do(e.env, "GET", "/assets", uGAdmin, nil).Body.String()
	if !strings.Contains(b, "No external assets are shown to you") || !strings.Contains(b, `id="add-asset"`) {
		t.Error("empty state or add panel missing")
	}
}

func TestAssetsPageGroupMarkup(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	var fs []store.AssetFinding
	for i := 0; i < 5; i++ {
		fs = append(fs, store.AssetFinding{VulnID: fmt.Sprintf("CVE-2026-91%02d", i), Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "r"})
	}
	if err := e.st.ReplaceAssetFindings(context.Background(), "alpha-fw", fs); err != nil {
		t.Fatal(err)
	}
	b := do(e.env, "GET", "/assets", uGViewer, nil).Body.String()
	for _, id := range []string{"alpha-fw", "bravo-fw"} {
		if !strings.Contains(b, `data-group="`+id+`"`) {
			t.Errorf("group %s missing", id)
		}
	}
	if !strings.Contains(b, "CVEs of ") {
		t.Error("group label missing")
	}
	// every CVE line carries the group of its asset; the "more" control names the asset
	cve := regexp.MustCompile(`(?s)<tr class="ag g\d agitem" data-group="([a-z-]+)"><td colspan="9">(.*?)</td></tr>`)
	n := 0
	for _, m := range cve.FindAllStringSubmatch(b, -1) {
		if strings.Contains(m[2], "CVE-2026-91") {
			n++
			if m[1] != "alpha-fw" {
				t.Errorf("CVE of alpha-fw in group %s", m[1])
			}
		}
		if strings.Contains(m[2], "<details") && !strings.Contains(m[2], "verask") && (m[1] != "alpha-fw" || !strings.Contains(m[2], "Show 2 more of 5 CVEs of ")) {
			t.Errorf("more control: group %s: %s", m[1], m[2])
		}
	}
	if n != 4 { // 3 shown plus the details row that holds the other 2
		t.Errorf("rows with CVEs: %d, want 4", n)
	}
	if strings.Contains(b, `<td colspan="2"></td>`) {
		t.Error("old unlabelled detail rows")
	}
}

// Without [[tenant]] blocks the loader gives every asset the default tenant and
// accepts that name in the file: the form must not call it unknown.
func TestAssetsFormAcceptsDefaultTenant(t *testing.T) {
	t.Parallel()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: rollout.New(rollout.Options{KillSwitchPath: filepath.Join(t.TempDir(), "KILL")}),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Assets: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{srv: srv, h: srv.Handler(), st: st}
	if defaultTenantID != config.DefaultTenantID {
		t.Fatalf("defaultTenantID %q differs from the config's %q", defaultTenantID, config.DefaultTenantID)
	}
	b := do(e, "GET", "/assets", admin, nil).Body.String()
	if !strings.Contains(b, `data-tenants="`+config.DefaultTenantID+`" data-tenants-required=""`) {
		t.Errorf("form attributes: %s", regexp.MustCompile(`data-tenants="[^"]*" data-tenants-required="[^"]*"`).FindString(b))
	}
	p := filepath.Join(t.TempDir(), "assets.toml")
	toml := "[[asset]]\nid = \"x\"\nname = \"X\"\ntenant = \"" + config.DefaultTenantID + "\"\nkind = \"saas\"\ncpe = \"cpe:2.3:a:v:p:*:*:*:*:*:*:*:*\"\n"
	if err := os.WriteFile(p, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadAssets(p, []string{config.DefaultTenantID}, false); err != nil {
		t.Fatalf("the loader rejects the default tenant: %v", err)
	}
}
