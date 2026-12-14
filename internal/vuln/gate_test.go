package vuln

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The host scan and the image scan share one Trivy: two runs must never overlap.
func TestTrivyRunsOneProcessAtATime(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "busy")
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	bin := fakeTrivy(t, `mkdir `+lock+` || exit 9
sleep 0.2
rmdir `+lock+`
cat `+fix)
	tr := &Trivy{Binary: bin, CacheDir: "/c", Timeout: 10 * time.Second}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				_, err = tr.Scan(context.Background(), []byte(`{"bomFormat":"CycloneDX"}`))
			} else {
				_, err = tr.ScanImage(context.Background(), "registry.example/app@sha256:"+strings.Repeat("a", 64), ImageAuth{})
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("overlapping trivy runs or scan error: %v", err)
		}
	}
}

func TestTrivyWaitHonoursCancel(t *testing.T) {
	tr := &Trivy{Binary: "/nonexistent", Timeout: time.Second}
	rel, err := tr.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := tr.Scan(ctx, []byte("{}")); err == nil {
		t.Fatal("scan did not stop while waiting")
	}
}

func TestSleepCtx(t *testing.T) {
	if !sleepCtx(context.Background(), 0) {
		t.Fatal("zero delay must not wait")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepCtx(ctx, time.Hour) {
		t.Fatal("a cancelled wait must report false")
	}
}

// Cancelling while a scan waits for the Trivy slot returns at once, and the slot of the running scan
// stays held until its owner releases it (a cancelled waiter must not take or free it).
func TestTrivyGateCancelReturnsPromptlyAndKeepsSlot(t *testing.T) {
	tr := &Trivy{Binary: "/nonexistent", Timeout: time.Minute}
	rel, err := tr.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := tr.Scan(ctx, []byte("{}"))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // the scan is waiting for the slot
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("scan did not fail after the cancel")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("returned %v after the cancel", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not return after the cancel")
	}
	// the cancelled waiter did not take the slot: it is still held by the first owner...
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if r, err := tr.acquire(ctx2); err == nil {
		r()
		t.Fatal("the slot was free while its owner still held it")
	}
	// ...and free again after the owner releases it.
	rel()
	ctx3, cancel3 := context.WithTimeout(context.Background(), time.Second)
	defer cancel3()
	r, err := tr.acquire(ctx3)
	if err != nil {
		t.Fatalf("the slot leaked: %v", err)
	}
	r()
}

type delayEngine struct{ calls chan struct{} }

func (e delayEngine) Scan(context.Context, []byte) (Report, error)      { return Report{}, nil }
func (e delayEngine) ScanImage(context.Context, string) (Report, error) { return Report{}, nil }
func (e delayEngine) ReleaseKnown(context.Context, string, string) (bool, error) {
	return false, nil
}
func (e delayEngine) DBStatus() DBStatus {
	select {
	case e.calls <- struct{}{}:
	default:
	}
	return DBStatus{} // not present: a pass returns at once
}

// StartDelay holds back the first pass of the host scanner and of the image scanner, and a cancel
// during the delay ends Run without a pass.
func TestScannerStartDelay(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	runs := map[string]func(ctx context.Context, e delayEngine, d time.Duration){
		"host": func(ctx context.Context, e delayEngine, d time.Duration) {
			(&Scanner{Engine: e, Interval: time.Hour, StartDelay: d, Log: log}).Run(ctx)
		},
		"image": func(ctx context.Context, e delayEngine, d time.Duration) {
			(&ImageScanner{Engine: e, StartDelay: d, Log: log}).Run(ctx)
		},
	}
	for name, run := range runs {
		t.Run(name+" honoured", func(t *testing.T) {
			e := delayEngine{calls: make(chan struct{}, 1)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Now()
			go run(ctx, e, 300*time.Millisecond)
			select {
			case <-e.calls:
				if d := time.Since(start); d < 250*time.Millisecond {
					t.Fatalf("first pass after %v, want about 300ms", d)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no pass after the delay")
			}
		})
		t.Run(name+" cancellable", func(t *testing.T) {
			e := delayEngine{calls: make(chan struct{}, 1)}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { run(ctx, e, time.Hour); close(done) }()
			time.Sleep(30 * time.Millisecond)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not stop during the delay")
			}
			select {
			case <-e.calls:
				t.Fatal("a pass ran during the delay")
			default:
			}
		})
	}
}
