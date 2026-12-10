package zabbixsetup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeExecutable makes the package believe the binary is exe. It restores the real lookup at the end.
func fakeExecutable(t *testing.T, exe string) {
	t.Helper()
	old := executable
	executable = func() (string, error) { return exe, nil }
	t.Cleanup(func() { executable = old })
}

// shipTemplates writes the two template files of e into dir/lab/zabbix under their shipped names.
func shipTemplates(t *testing.T, e *env, dir string) {
	t.Helper()
	zdir := filepath.Join(dir, "lab", "zabbix")
	must(t, os.MkdirAll(zdir, 0o750))
	for src, name := range map[string]string{e.o.InventoryTemplate: InventoryTemplateFile, e.o.StatusTemplate: StatusTemplateFile} {
		b, err := os.ReadFile(src) // #nosec G304 -- test file
		must(t, err)
		must(t, os.WriteFile(filepath.Join(zdir, name), b, 0o600))
	}
}

func TestDefaultTemplatesComeFromTheCheckoutOfTheBinary(t *testing.T) {
	e := newEnv(t)
	root := t.TempDir()
	shipTemplates(t, e, root)
	must(t, os.MkdirAll(filepath.Join(root, "bin"), 0o750))
	exe := filepath.Join(root, "bin", "patchsight")
	must(t, os.WriteFile(exe, nil, 0o600))
	fakeExecutable(t, exe)
	e.o.InventoryTemplate, e.o.StatusTemplate = "", ""
	out := e.run(t)
	if n := len(e.f.tables["template"]); n != 2 {
		t.Fatalf("templates = %d, want 2\n%s", n, out)
	}
	want := filepath.Join(root, "lab", "zabbix", InventoryTemplateFile)
	if !strings.Contains(out, want) {
		t.Errorf("summary does not name the used file %s:\n%s", want, out)
	}
}

func TestDefaultTemplatesIgnoreTheWorkingDirectory(t *testing.T) {
	e := newEnv(t)
	cwd := t.TempDir()
	shipTemplates(t, e, cwd) // lab/zabbix/*.yaml in the working directory must not be used
	t.Chdir(cwd)
	elsewhere := t.TempDir()
	fakeExecutable(t, filepath.Join(elsewhere, "patchsight"))
	e.o.InventoryTemplate = ""
	var sb strings.Builder
	err := Run(t.Context(), e.o, &sb)
	if err == nil {
		t.Fatalf("Run succeeded with the templates of the working directory:\n%s", sb.String())
	}
	for _, s := range []string{"-inventory-template", InventoryTemplateFile, elsewhere} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q does not name %q", err, s)
		}
	}
	if n := len(e.f.tables["template"]); n != 0 {
		t.Errorf("templates = %d, want 0 (nothing imported)", n)
	}
}

func TestExplicitTemplatePathNeedsNoBinaryFolder(t *testing.T) {
	e := newEnv(t)
	fakeExecutable(t, filepath.Join(t.TempDir(), "patchsight"))
	e.run(t) // newEnv sets both paths: the folder of the binary is not used
	if n := len(e.f.tables["template"]); n != 2 {
		t.Errorf("templates = %d, want 2", n)
	}
}
