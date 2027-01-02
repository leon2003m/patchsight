package vuln

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/store"
)

// A VEX repository refresh may have withdrawn a statement: an image that carries
// one is scanned again, without waiting for a new Trivy DB.
func TestImageRescanAfterVEXRefresh(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("a", "registry:5000/vex", 'a'), hostWith("b", "registry:5000/plain", 'b')}); err != nil {
		t.Fatal(err)
	}
	vexed := finding()
	vexed[0].VexStatus = store.VexNotAffected
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)}, out: finding(), reports: map[string]Report{
		"registry:5000/vex@" + digest('a'): {Findings: vexed, OSFamily: "debian", OSName: "12", Sections: 1},
	}}
	sc := secScanner(st, eng, &clock)
	sc.Once(ctx)
	if len(eng.calls) != 2 {
		t.Fatalf("first pass: %v", eng.calls)
	}
	clock = clock.Add(time.Hour)
	sc.Once(ctx)
	if len(eng.calls) != 2 {
		t.Fatalf("nothing changed: %v", eng.calls)
	}
	if err := st.SaveVEXSuccess(ctx); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	sc.Once(ctx)
	if len(eng.calls) != 3 || eng.calls[2] != "registry:5000/vex@"+digest('a') {
		t.Fatalf("after the refresh only the image with a statement is due: %v", eng.calls)
	}
	clock = clock.Add(time.Minute)
	sc.Once(ctx)
	if len(eng.calls) != 3 {
		t.Fatalf("scanned again without a new refresh: %v", eng.calls)
	}
}
