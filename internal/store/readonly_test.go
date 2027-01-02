package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenReadOnlyRefusesWrites(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "t.db")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES ('x','y')`); err == nil {
		t.Fatal("INSERT succeeded on the read-only store")
	}
	if _, err := r.db.Exec(`CREATE TABLE x (a)`); err == nil {
		t.Fatal("CREATE succeeded on the read-only store")
	}
	if _, err := OpenReadOnly(filepath.Join(t.TempDir(), "missing.db")); err == nil {
		t.Fatal("a missing database must not be created")
	}
}

// The writer keeps writing (WAL) while a reader without write access to the
// directory reads, and the reader sees the new data. The second round also
// makes the files themselves read-only for the reader's open.
func TestOpenReadOnlyWALReadOnlyDir(t *testing.T) {
	// serial: t.Setenv (the production SQLite settings) cannot run in a parallel test
	t.Setenv(TestProdSQLiteEnv, "1") // needs the production WAL files / timings
	for _, filesRO := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "t.db")
		w, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "before", ZabbixID: "1"}}); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"", "-wal", "-shm"} {
			if _, err := os.Stat(path + f); err != nil {
				t.Fatalf("%s missing: %v", f, err)
			}
		}
		if filesRO {
			for _, f := range []string{"", "-wal", "-shm"} {
				_ = os.Chmod(path+f, 0o444)
			}
		}
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReadOnly(path)
		if err != nil {
			_ = os.Chmod(dir, 0o755)
			t.Fatalf("filesRO=%v: %v", filesRO, err)
		}
		count := func() int {
			hs, err := r.ListHostsScoped(ctx, AllScope)
			if err != nil {
				t.Fatalf("filesRO=%v: %v", filesRO, err)
			}
			return len(hs)
		}
		if n := count(); n != 1 {
			t.Fatalf("filesRO=%v: before: %d hosts", filesRO, n)
		}
		if !filesRO { // the writer needs its files; a writer on read-only files is not a real setup
			if err := w.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "before", ZabbixID: "1"}, {Name: "after", ZabbixID: "2"}}); err != nil {
				t.Fatal(err)
			}
			if n := count(); n != 2 {
				t.Fatalf("new data not visible: %d hosts", n)
			}
		}
		r.Close()
		_ = os.Chmod(dir, 0o755)
		w.Close()
	}
}

// Temp data (sorts, temporary indexes) must stay in memory: the bot's /tmp is a
// small tmpfs and a spill there fails as "database or disk is full".
func TestOpenReadOnlyTempStoreMemory(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "t.db")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var ts int
	if err := r.db.QueryRow(`PRAGMA temp_store`).Scan(&ts); err != nil || ts != 2 {
		t.Fatalf("temp_store = %d, %v; want 2 (memory)", ts, err)
	}
}
