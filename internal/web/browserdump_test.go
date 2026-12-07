package web

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// dumpDOM runs the headless browser once on url and returns the dumped DOM. A headless
// Chromium sometimes stalls at start-up or exit when the machine is busy (many packages
// test in parallel), and then nothing ever comes out. So every attempt gets a fresh
// profile and a short limit, the whole process group is killed on timeout (helper
// processes would keep the output pipe open), and a stalled attempt is retried.
func dumpDOM(t *testing.T, browser, url string, extra ...string) []byte {
	t.Helper()
	const attempts = 3
	var lastErr error
	for i := 0; i < attempts; i++ {
		profile, err := os.MkdirTemp(t.TempDir(), "profile")
		if err != nil {
			t.Fatal(err)
		}
		args := append([]string{"--headless", "--no-sandbox", "--disable-gpu", "--password-store=basic",
			"--disable-dev-shm-usage", "--disable-crash-reporter", "--disable-breakpad", "--no-first-run",
			"--disable-background-networking", "--disable-component-update", "--disable-sync",
			"--user-data-dir=" + profile}, extra...)
		args = append(args, "--dump-dom", url)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		cmd := exec.CommandContext(ctx, browser, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 2 * time.Second
		var out bytes.Buffer
		cmd.Stdout = &out
		err = cmd.Run()
		cancel()
		if err == nil {
			return out.Bytes()
		}
		lastErr = err
		t.Logf("browser attempt %d/%d on %s stalled or failed: %v", i+1, attempts, url, err)
	}
	t.Fatalf("%s: browser: %v", url, lastErr)
	return nil
}
