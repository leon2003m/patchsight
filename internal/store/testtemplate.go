package store

import (
	"os"
	"path/filepath"
	"sync"
)

// testTemplate is a database that this test binary migrated once (see seedFromTestTemplate).
var testTemplate struct {
	once sync.Once
	img  []byte // the file contents; nil when the build failed
}

// seedFromTestTemplate writes a copy of a fully migrated database to path when path is a new,
// empty database of a test binary. Each test still gets a database file of its own, but it does
// not apply all migrations again: Open then finds every migration applied and only runs the
// startup checks. The migrations still run, once per test binary, on the template.
//
// It does nothing in the program (fastTestIO is false outside a test binary), with
// PW_TEST_PROD_SQLITE set, when the file has content, or when a test watches the migrations
// (MigrationLog, StartupTrace).
func seedFromTestTemplate(path string) {
	if !fastTestIO() || MigrationLog != nil || StartupTrace != nil {
		return
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
		return
	}
	for _, suffix := range []string{"-wal", "-journal"} {
		if _, err := os.Stat(path + suffix); err == nil {
			return
		}
	}
	testTemplate.once.Do(buildTestTemplate)
	if testTemplate.img == nil {
		return
	}
	_ = os.WriteFile(path, testTemplate.img, 0o600)
}

// buildTestTemplate migrates a database in a temporary directory and keeps its contents.
func buildTestTemplate() {
	dir, err := os.MkdirTemp("", "pw-store-template-")
	if err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(dir) }() // best-effort cleanup of a scratch dir
	p := filepath.Join(dir, "template.db")
	s, err := openMigrate(p, false)
	if err != nil {
		return
	}
	if err := s.Close(); err != nil {
		return
	}
	img, err := os.ReadFile(p) // #nosec G304 -- path in the directory created above
	if err == nil {
		testTemplate.img = img
	}
}
