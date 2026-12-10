package store

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// ownProcessEnv names the test that a child process of the test binary runs (see runInOwnProcess).
const ownProcessEnv = "PW_STORE_TEST_OWN_PROCESS"

// runInOwnProcess lets a long test that changes package globals (switches of the code paths, counters)
// run at the same time as the parallel tests: the test binary runs the test again in a child process,
// where it runs alone and serial, as before. The parent waits for the child and fails with its output.
// The test calls it first and returns at once when it reports false:
//
//	if !runInOwnProcess(t) {
//		return
//	}
//
// It reports true in the child: the test body runs there. Each global stays private to its process.
func runInOwnProcess(t *testing.T) bool {
	t.Helper()
	if os.Getenv(ownProcessEnv) == t.Name() {
		return true
	}
	t.Parallel()
	args := []string{"-test.run=^" + t.Name() + "$", "-test.count=1", "-test.v"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	if d, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+time.Until(d).Round(time.Second).String())
	}
	cmd := exec.Command(os.Args[0], args...) // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), ownProcessEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	// every line of the child gets a prefix: go test -json must not read its "--- PASS" lines as results
	shown := "child| " + strings.ReplaceAll(strings.TrimRight(string(out), "\n"), "\n", "\nchild| ")
	if err != nil {
		t.Fatalf("%s in its own process: %v\n%s", t.Name(), err, shown)
	}
	if !strings.Contains(string(out), "\n--- PASS: "+t.Name()+" (") {
		t.Fatalf("%s did not run in its own process:\n%s", t.Name(), shown)
	}
	if testing.Verbose() {
		t.Logf("output of the own process:\n%s", shown)
	}
	return false
}
