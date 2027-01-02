package web

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
)

// The unix socket must never be visible with a mode from the umask: a watcher
// that polls the path while Listen runs (umask 0) only ever sees mode 0660.
func TestUnixSocketHasNoUmaskWindow(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "ls")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "web.sock")

	var stop, bad atomic.Bool
	var badMode atomic.Uint32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			if fi, err := os.Lstat(path); err == nil && fi.Mode().Perm() != 0o660 {
				bad.Store(true)
				badMode.Store(uint32(fi.Mode().Perm()))
			}
		}
	}()
	for i := 0; i < 300 && !bad.Load(); i++ {
		l, err := ListenContext(context.Background(), "unix:"+path, false)
		if err != nil {
			stop.Store(true)
			<-done
			t.Fatal(err)
		}
		_ = l.Close()
	}
	stop.Store(true)
	<-done
	if bad.Load() {
		t.Fatalf("socket was visible with mode %o", badMode.Load())
	}
}

func TestUnixSocketServesAndCleansUp(t *testing.T) {
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "ls")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "web.sock")
	l, err := ListenContext(context.Background(), "unix:"+path, false)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", fi, err)
	}
	go func() {
		if c, err := l.Accept(); err == nil {
			_, _ = c.Write([]byte("ok"))
			_ = c.Close()
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := c.Read(buf); err != nil || string(buf) != "ok" {
		t.Fatalf("read %q %v", buf, err)
	}
	_ = c.Close()
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("left in the socket dir: %v", ents)
	}
	_ = l.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("socket not removed on Close: %v", err)
	}
	// a stale socket from a crash is replaced
	l2, err := ListenContext(context.Background(), "unix:"+path, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
}
