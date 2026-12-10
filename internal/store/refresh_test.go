package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshStatePersists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "r.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := st.RefreshState(ctx); err != nil || !rs.LastOK.IsZero() || rs.Failed {
		t.Fatalf("fresh: %+v %v", rs, err)
	}
	if err := st.RecordRefresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordRefresh(ctx, ReasonZeroHosts); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.RefreshState(ctx)
	if !rs.Failed || rs.Reason != ReasonZeroHosts || rs.LastOK.IsZero() {
		t.Fatalf("after zero: %+v", rs)
	}
	_ = st.Close()

	// A restart must not reset the failure to "fine".
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rs, _ = st.RefreshState(ctx)
	if !rs.Failed || rs.Reason != ReasonZeroHosts {
		t.Fatalf("after restart: %+v", rs)
	}
	// Another failure replaces the reason; success clears the failure.
	_ = st.RecordRefresh(ctx, ReasonZabbix)
	if rs, _ = st.RefreshState(ctx); rs.Reason != ReasonZabbix {
		t.Errorf("zabbix error: %+v", rs)
	}
	_ = st.RecordRefresh(ctx, "")
	if rs, _ = st.RefreshState(ctx); rs.Failed || rs.Reason != "" {
		t.Errorf("success: %+v", rs)
	}
}

func TestRefreshProblemNeedsTwoFailures(t *testing.T) {
	t.Parallel()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	maxAge, started := 30*time.Minute, time.Time{}
	problem := func() bool {
		rs, err := st.RefreshState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return rs.Problem(time.Now(), maxAge, started)
	}
	_ = st.RecordRefresh(ctx, "")
	_ = st.RecordRefresh(ctx, ReasonZabbix)
	if rs, _ := st.RefreshState(ctx); !rs.Failed || rs.ConsecutiveFailures != 1 || problem() {
		t.Fatalf("one failure must not be a problem: %+v", rs)
	}
	_ = st.RecordRefresh(ctx, ReasonZabbix)
	if !problem() {
		t.Fatal("two failures in a row must be a problem")
	}
	_ = st.RecordRefresh(ctx, "")
	_ = st.RecordRefresh(ctx, ReasonZabbix)
	if problem() {
		t.Fatal("a success resets the count")
	}
	_ = st.RecordRefresh(ctx, "")
	_ = st.RecordRefresh(ctx, ReasonZeroHosts)
	if !problem() {
		t.Fatal("zero hosts must be a problem at once")
	}
	if !(RefreshState{LastOK: time.Now().Add(-2 * time.Hour)}).Problem(time.Now(), maxAge, started) {
		t.Fatal("old success must be stale")
	}
}
