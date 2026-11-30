package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestRefreshStatePersists(t *testing.T) {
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
