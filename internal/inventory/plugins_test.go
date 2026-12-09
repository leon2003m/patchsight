package inventory

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLangPlugins(t *testing.T) {
	in := langHead +
		"npm\tlodash\t4.17.20\t/opt/app/node_modules/lodash/package.json\t1\n" +
		"plugin\twordpress/plugin/akismet\t5.3.1\t/var/www/wp/wp-content/plugins/akismet/akismet.php\t1\n" +
		"plugin\twordpress/theme/twentytwenty\t2.1\t/var/www/wp/wp-content/themes/twentytwenty/style.css\t2\n" +
		"plugin\tdrupal/module/token\t8.x-1.12\t/var/www/d/modules/contrib/token/token.info.yml\t1\n" +
		"plugin\tnextcloud/app/files_pdfviewer\t2.8.0\t/var/www/nc/apps/files_pdfviewer/appinfo/info.xml\t1\n" +
		"plugin\twordpress/plugin/noversion\tunknown\t/var/www/wp/wp-content/plugins/noversion/n.php\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 1 || len(l.Plugins) != 5 || l.Rejected != 0 {
		t.Fatalf("got %d packages, %d plugins, %d rejected", len(l.Packages), len(l.Plugins), l.Rejected)
	}
	if p := l.Plugins[1]; p.App != "wordpress" || p.Kind != "theme" || p.Slug != "twentytwenty" || p.Version != "2.1" || p.Count != 2 || !p.Matchable() {
		t.Fatalf("theme: %+v", p)
	}
	if p := l.Plugins[4]; p.Version != VersionUnknown || p.Matchable() {
		t.Fatalf("unknown version must not be matchable: %+v", p)
	}
}

func TestParseLangPluginsRejectMalformed(t *testing.T) {
	in := langHead +
		"plugin\twordpress/akismet\t1.0\t/p\t1\n" + // no kind
		"plugin\tWordPress/plugin/x\t1.0\t/p\t1\n" + // upper case application
		"plugin\twordpress/plugin/bad slug\t1.0\t/p\t1\n" +
		"plugin\twordpress/plugin/x\t<?php echo 1\t/p\t1\n" + // header junk as version
		"plugin\twordpress/plugin/x\t1.0\trelative\t1\n" +
		"plugin\twordpress/plugin/dup\t1.0\t/p\t1\n" +
		"plugin\twordpress/plugin/dup\t1.0\t/q\t1\n" + // duplicate
		"plugin\twordpress/plugin/ok\t1.0\t/p\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Plugins) != 2 || l.Rejected != 6 {
		t.Fatalf("got %d plugins, %d rejected: %+v", len(l.Plugins), l.Rejected, l.Plugins)
	}
}

func TestParseLangPluginsCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(langHead)
	for i := 0; i < MaxPlugins+5; i++ {
		b.WriteString("plugin\twordpress/plugin/p" + strings.Repeat("a", 1) + itoa(i) + "\t1.0\t/p\t1\n")
	}
	var z bytes.Buffer // the agent delivers the lang item gzip-compressed (pw-compress.sh)
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write([]byte(b.String()))
	_ = zw.Close()
	l, err := ParseLang(GzipPrefix + base64.StdEncoding.EncodeToString(z.Bytes()))
	if err != nil || len(l.Plugins) != MaxPlugins || !l.Truncated {
		t.Fatalf("got %d plugins, truncated %v, %v", len(l.Plugins), l.Truncated, err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}

// scanTree runs the real pw-lang-scan.sh over a tree with sample plugin metadata files and
// returns the parsed result. The tree stands for /var/www; no dpkg file owns anything in it.
func scanTree(t *testing.T, files map[string]string, plugins string) LangScan {
	t.Helper()
	for _, b := range []string{"bash", "awk", "find", "sort", "comm", "xargs", "sed", "grep", "mktemp", "wc"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	d := t.TempDir()
	root := filepath.Join(d, "www")
	for p, c := range files {
		writeFile(t, filepath.Join(root, p), c, 0o644)
	}
	writeFile(t, filepath.Join(d, "dpkg", "a.list"), "/nonexistent\n", 0o644)
	script, err := filepath.Abs("../../lab/agent/pw-lang-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(d, "lang.txt")
	cmd := exec.Command("bash", script, out)
	cmd.Env = append(os.Environ(), "PW_LANG_ROOTS="+root, "PW_LANG_DPKG_LISTS="+filepath.Join(d, "dpkg", "*.list"), "PW_PLUGINS="+plugins)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLang(string(b))
	if err != nil {
		t.Fatalf("the scanner output does not parse: %v\n%s", err, b)
	}
	return l
}

var pluginSamples = map[string]string{
	// WordPress: plugin in a folder, single-file plugin, plugin with a malformed Version, theme
	"wp/wp-content/plugins/akismet/akismet.php":     "<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3.1\n * Author: x\n */\n",
	"wp/wp-content/plugins/akismet/class.other.php": "<?php\nclass A {}\n",
	"wp/wp-content/plugins/hello.php":               "<?php\n/*\nPlugin Name: Hello\nVersion: 1.7.2\n*/\n",
	"wp/wp-content/plugins/bad/bad.php":             "<?php\n/*\nPlugin Name: Bad\nVersion: <?php echo $v; ?>\n*/\n",
	"wp/wp-content/plugins/nover/nover.php":         "<?php\n/*\nPlugin Name: No version\n*/\n",
	"wp/wp-content/plugins/index.php":               "<?php // Silence is golden.\n",
	"wp/wp-content/themes/twentytwenty/style.css":   "/*\nTheme Name: Twenty Twenty\nVersion: 2.1\n*/\nbody{}\n",
	// Drupal: contrib module, core module (skipped), module without version
	"d/modules/contrib/token/token.info.yml":        "name: Token\ntype: module\n# Information added by Drupal.org packaging script\nversion: '8.x-1.12'\n",
	"d/core/modules/system/system.info.yml":         "name: System\ntype: module\nversion: VERSION\n",
	"d/modules/custom/mine/mine.info.yml":           "name: Mine\ntype: module\n",
	"d/themes/contrib/bootstrap/bootstrap.info.yml": "name: Bootstrap\ntype: theme\nversion: \"5.0.1\"\n",
	// Nextcloud
	"nc/apps/files_pdfviewer/appinfo/info.xml": "<?xml version=\"1.0\"?>\n<info>\n <id>files_pdfviewer</id>\n <version>2.8.0</version>\n</info>\n",
	// GLPI
	"glpi/plugins/fusioninventory/setup.php": "<?php\ndefine('PLUGIN_FUSIONINVENTORY_VERSION', '10.0.1+1.0');\n",
	// Joomla
	"j/administrator/components/com_foo/foo.xml": "<?xml version=\"1.0\"?>\n<extension type=\"component\" version=\"4.0\" method=\"upgrade\">\n<name>COM_FOO</name>\n<version>3.4.5</version>\n</extension>\n",
	// Moodle: only below a directory with lib/moodlelib.php
	"m/lib/moodlelib.php":           "<?php\n",
	"m/mod/choice/version.php":      "<?php\n$plugin->component = 'mod_choice';\n$plugin->version = 2024010100;\n$plugin->release = '3.1 (Build 1)';\n",
	"other/local/thing/version.php": "<?php\n$plugin->version = 1;\n",
}

func pluginKey(p AppPlugin) string { return p.App + "/" + p.Kind + "/" + p.Slug }

func TestScanPlugins(t *testing.T) {
	l := scanTree(t, pluginSamples, "1")
	got := map[string]AppPlugin{}
	for _, p := range l.Plugins {
		got[pluginKey(p)] = p
	}
	want := map[string]string{
		"wordpress/plugin/akismet": "5.3.1", "wordpress/plugin/hello": "1.7.2",
		"wordpress/plugin/bad": VersionUnknown, "wordpress/plugin/nover": VersionUnknown,
		"wordpress/theme/twentytwenty": "2.1",
		"drupal/module/token":          "8.x-1.12", "drupal/module/mine": VersionUnknown, "drupal/theme/bootstrap": "5.0.1",
		"nextcloud/app/files_pdfviewer": "2.8.0",
		"glpi/plugin/fusioninventory":   "10.0.1+1.0",
		"joomla/component/com_foo":      "3.4.5",
		"moodle/plugin/mod_choice":      "3.1",
	}
	for k, v := range want {
		if p, ok := got[k]; !ok || p.Version != v {
			t.Errorf("%s: got %+v, want version %s", k, p, v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d plugins, want %d: %v", len(got), len(want), got)
	}
	for k := range got {
		if strings.Contains(k, "system") || strings.Contains(k, "index") || strings.Contains(k, "thing") {
			t.Errorf("must not be listed: %s", k)
		}
	}
	if p := got["wordpress/plugin/akismet"]; !strings.HasSuffix(p.Path, "/wp-content/plugins/akismet/akismet.php") || p.Count != 1 {
		t.Errorf("path: %+v", p)
	}
	if l.Truncated || l.Rejected != 0 || len(l.Packages) != 0 {
		t.Errorf("unexpected: truncated %v, rejected %d, packages %d", l.Truncated, l.Rejected, len(l.Packages))
	}
}

func TestScanPluginsOffByDefault(t *testing.T) {
	if l := scanTree(t, pluginSamples, "0"); len(l.Plugins) != 0 {
		t.Fatalf("PW_PLUGINS=0 must list no plugin: %+v", l.Plugins)
	}
}

func TestScanPluginsTwoSites(t *testing.T) {
	l := scanTree(t, map[string]string{
		"a/wp-content/plugins/x/x.php": "<?php\n/* Plugin Name: X\nVersion: 1.0 */\n",
		"b/wp-content/plugins/x/x.php": "<?php\n/* Plugin Name: X\nVersion: 1.0 */\n",
	}, "1")
	if len(l.Plugins) != 1 || l.Plugins[0].Count != 2 || l.Plugins[0].Version != "1.0" {
		t.Fatalf("same plugin and version on two sites is one row with count 2: %+v", l.Plugins)
	}
}
