package inventory

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSandboxed(t *testing.T) {
	in := "#pw-v1 sandboxed\n@truncated\t0\n" +
		"snap\tfirefox\t128.0\tlatest/stable\t/snap/firefox/current\n" +
		"flatpak\torg.gimp.GIMP\t2.10.38\tflathub\t/var/lib/flatpak/app/org.gimp.GIMP\n" +
		"flatpak\torg.gimp.GIMP\t2.10.38\tflathub\t/var/lib/flatpak/app/org.gimp.GIMP\n" + // duplicate: one row, no reject
		"appimage\tTabby\t\t\t/home/u/Applications/Tabby.AppImage\n" +
		"deb\tnope\t1\t\t/x\n" + // unknown kind
		"snap\tbad name;\t1\t\t/x\n" + // bad name
		"snap\tonly\ttwo\n" // wrong field count
	sc, err := ParseSandboxed(in)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Truncated || len(sc.Apps) != 3 || sc.Rejected != 3 {
		t.Fatalf("got %+v", sc)
	}
	if a := sc.Apps[0]; a.Kind != SandboxSnap || a.Name != "firefox" || a.Version != "128.0" || a.Origin != "latest/stable" {
		t.Errorf("snap %+v", a)
	}
	if a := sc.Apps[2]; a.Kind != SandboxAppImage || a.Version != "" || a.Origin != "" || a.Path == "" {
		t.Errorf("appimage %+v", a)
	}
}

func TestParseSandboxedEmptyAndTruncated(t *testing.T) {
	sc, err := ParseSandboxed("#pw-v1 sandboxed\n@truncated\t0\n")
	if err != nil || len(sc.Apps) != 0 || sc.Truncated || sc.Rejected != 0 {
		t.Fatalf("empty list: %+v %v", sc, err)
	}
	sc, err = ParseSandboxed("#pw-v1 sandboxed\n@truncated\t1\n")
	if err != nil || !sc.Truncated {
		t.Fatalf("truncated: %+v %v", sc, err)
	}
}

func TestParseSandboxedBad(t *testing.T) {
	for name, in := range map[string]string{
		"no header":     "snap\tx\t1\t\t/x\n",
		"wrong header":  "#pw-v1 lang\n@truncated\t0\n",
		"no truncated":  "#pw-v1 sandboxed\nsnap\tx\t1\t\t/x\n",
		"bad truncated": "#pw-v1 sandboxed\n@truncated\t2\n",
		"diagnostic":    "snap list failed\n",
		"header only":   "#pw-v1 sandboxed\n",
		"empty":         "",
	} {
		if _, err := ParseSandboxed(in); !errors.Is(err, ErrBadHeader) {
			t.Errorf("%s: err %v, want ErrBadHeader", name, err)
		}
	}
	var b strings.Builder
	b.WriteString("#pw-v1 sandboxed\n@truncated\t0\n")
	for i := 0; i <= MaxSandboxedRows; i++ {
		fmt.Fprintf(&b, "snap\tapp%d\t\t\t\n", i)
	}
	if _, err := ParseSandboxed(b.String()); !errors.Is(err, ErrTooManyRows) {
		t.Errorf("too many rows: %v", err)
	}
}

func FuzzParseSandboxed(f *testing.F) {
	f.Add("#pw-v1 sandboxed\n@truncated\t0\nsnap\ta\t1\t\t/x\n")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseSandboxed(s) })
}

// runSandboxedScript runs the real script with fake tools. snapOut/flatpakOut "" = the tool is missing,
// "FAIL" = the tool exits non-zero.
func runSandboxedScript(t *testing.T, snapOut, flatpakOut string, extra ...string) (string, error) {
	t.Helper()
	d := t.TempDir()
	tool := func(name, out string) string {
		if out == "" {
			return filepath.Join(d, "missing-"+name)
		}
		p := filepath.Join(d, name)
		body := "#!/bin/bash\ncat <<'EOF'\n" + out + "EOF\n"
		if out == "FAIL" {
			body = "#!/bin/bash\nexit 3\n"
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil { // #nosec G306 -- test fixture
			t.Fatal(err)
		}
		return p
	}
	script, err := filepath.Abs("../../lab/agent/pw-sandboxed.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(), "PW_SB_SNAP="+tool("snap", snapOut), "PW_SB_FLATPAK="+tool("flatpak", flatpakOut), "PW_SB_HOMES="+filepath.Join(d, "home", "*"))
	cmd.Env = append(cmd.Env, extra...)
	b, err := cmd.Output()
	return string(b), err
}

func TestSandboxedScriptSnapFlatpak(t *testing.T) {
	snap := "Name      Version   Rev    Tracking       Publisher   Notes\ncore22    20240111  1380   latest/stable  canonical✓  base\nfirefox   128.0.3   4336   latest/stable  mozilla✓    -\n"
	flat := "org.gimp.GIMP\t2.10.38\tflathub\tsystem\ncom.example.NoVersion\t\tmyremote\tuser\n"
	out, err := runSandboxedScript(t, snap, flat)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSandboxed(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if sc.Rejected != 0 {
		t.Errorf("rejected rows: %s", out)
	}
	want := map[string]SandboxedApp{
		"core22":                {SandboxSnap, "core22", "20240111", "latest/stable", "/snap/core22/current"},
		"firefox":               {SandboxSnap, "firefox", "128.0.3", "latest/stable", "/snap/firefox/current"},
		"org.gimp.GIMP":         {SandboxFlatpak, "org.gimp.GIMP", "2.10.38", "flathub", "/var/lib/flatpak/app/org.gimp.GIMP"},
		"com.example.NoVersion": {SandboxFlatpak, "com.example.NoVersion", "", "myremote", ""},
	}
	if len(sc.Apps) != len(want) {
		t.Fatalf("apps %+v\n%s", sc.Apps, out)
	}
	for _, a := range sc.Apps {
		if want[a.Name] != a {
			t.Errorf("%s: got %+v want %+v", a.Name, a, want[a.Name])
		}
	}
}

func TestSandboxedScriptNoTools(t *testing.T) {
	d := t.TempDir()
	out, err := runSandboxedScript(t, "", "", "PW_SB_HOMES="+filepath.Join(d, "none", "*"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSandboxed(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, a := range sc.Apps {
		if a.Kind != SandboxAppImage { // only AppImage files of the real /opt and /usr/local/bin may show up
			t.Errorf("unexpected %+v", a)
		}
	}
}

func TestSandboxedScriptToolFailsIsNotClean(t *testing.T) {
	out, err := runSandboxedScript(t, "FAIL", "")
	if err == nil {
		t.Fatalf("a failing snap must make the script fail, got output:\n%s", out)
	}
	if _, err := runSandboxedScript(t, "", "FAIL"); err == nil {
		t.Fatal("a failing flatpak must make the script fail")
	}
}

func TestSandboxedScriptAppImages(t *testing.T) {
	d := t.TempDir()
	home := filepath.Join(d, "home")
	for _, f := range []string{"alice/Applications/Tabby.AppImage", "alice/.local/bin/Joplin-2.14.appimage", "alice/Applications/readme.txt", "alice/Applications/sub/Deep.AppImage"} {
		p := filepath.Join(home, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- test fixture
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil { // #nosec G306 -- test fixture
			t.Fatal(err)
		}
	}
	out, err := runSandboxedScript(t, "", "", "PW_SB_HOMES="+filepath.Join(home, "*"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSandboxed(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := map[string]bool{}
	for _, a := range sc.Apps {
		if a.Kind == SandboxAppImage && strings.HasPrefix(a.Path, home) {
			got[a.Name] = true
		}
	}
	if len(got) != 2 || !got["Tabby"] || !got["Joplin-2.14"] {
		t.Errorf("found %v\n%s", got, out)
	}
}

func TestSandboxedScriptRowCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("Name Version Rev Tracking Publisher Notes\n")
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "app%d 1.0 1 latest/stable x -\n", i)
	}
	out, err := runSandboxedScript(t, b.String(), "", "PW_SB_MAX_ROWS=4", "PW_SB_HOMES="+filepath.Join(t.TempDir(), "x", "*"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSandboxed(out)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.Truncated || len(sc.Apps) != 4 {
		t.Errorf("cap: truncated=%v apps=%d\n%s", sc.Truncated, len(sc.Apps), out)
	}
}

func TestParseSandboxedUnreadable(t *testing.T) {
	sc, err := ParseSandboxed("#pw-v1 sandboxed\n@truncated\t0\n@unreadable\t3\nsnap\tfirefox\t128.0\tlatest/stable\t/snap/firefox/current\n")
	if err != nil || sc.Truncated || sc.Unreadable != 3 || len(sc.Apps) != 1 || sc.Rejected != 0 {
		t.Fatalf("unreadable with rows: %+v %v", sc, err)
	}
	sc, err = ParseSandboxed("#pw-v1 sandboxed\n@truncated\t1\n@unreadable\t2\n")
	if err != nil || !sc.Truncated || sc.Unreadable != 2 {
		t.Fatalf("unreadable and truncated: %+v %v", sc, err)
	}
	sc, err = ParseSandboxed("#pw-v1 sandboxed\n@truncated\t0\n")
	if err != nil || sc.Unreadable != 0 {
		t.Fatalf("no unreadable line: %+v %v", sc, err)
	}
	for _, bad := range []string{"0", "-1", "x", "", "01", "100001"} {
		if _, err := ParseSandboxed("#pw-v1 sandboxed\n@truncated\t0\n@unreadable\t" + bad + "\n"); err == nil {
			t.Errorf("bad count %q accepted", bad)
		}
	}
}

// A home directory the zabbix user cannot enter is reported as unreadable, the list is not truncated.
func TestSandboxedScriptUnreadableHome(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory")
	}
	home := filepath.Join(t.TempDir(), "home")
	for _, f := range []string{"alice/Applications/Tabby.AppImage", "bob/Applications/Hidden.AppImage"} {
		p := filepath.Join(home, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- test fixture
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil { // #nosec G306 -- test fixture
			t.Fatal(err)
		}
	}
	// /opt of the test machine may hold a directory that cannot be read: count it as a baseline
	base, err := runSandboxedScript(t, "", "", "PW_SB_HOMES="+filepath.Join(home, "*"))
	if err != nil {
		t.Fatal(err)
	}
	bsc, err := ParseSandboxed(base)
	if err != nil {
		t.Fatalf("%v\n%s", err, base)
	}
	bob := filepath.Join(home, "bob")
	if err := os.Chmod(bob, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bob, 0o755) }) // #nosec G302 -- let the temp dir be removed
	out, err := runSandboxedScript(t, "", "", "PW_SB_HOMES="+filepath.Join(home, "*"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseSandboxed(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if sc.Truncated || sc.Unreadable != bsc.Unreadable+1 {
		t.Errorf("want not truncated and one more unreadable than the baseline: truncated=%v unreadable=%d\n%s", sc.Truncated, sc.Unreadable, out)
	}
	found := false
	for _, a := range sc.Apps {
		if a.Name == "Tabby" {
			found = true
		}
		if a.Name == "Hidden" {
			t.Errorf("read an unreadable home: %+v", a)
		}
	}
	if !found {
		t.Errorf("the readable home was not listed\n%s", out)
	}
}
