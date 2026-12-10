package store

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

// A start logs every migration it applies (name, duration) and a summary; a
// start with nothing to apply logs nothing.
func TestMigrationsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	MigrationLog = slog.New(slog.NewTextHandler(&buf, nil))
	t.Cleanup(func() { MigrationLog = nil })
	path := filepath.Join(t.TempDir(), "m.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	out := buf.String()
	if !strings.Contains(out, "database migration applied") || !strings.Contains(out, "name=0167_") || !strings.Contains(out, "took=") ||
		!strings.Contains(out, "database migrated") || !strings.Contains(out, "latest=0176_") {
		t.Fatalf("log: %s", out)
	}
	buf.Reset()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if buf.Len() != 0 {
		t.Errorf("nothing was applied, but: %s", buf.String())
	}
}
