package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestPerfHostPages times the store calls of the host pages on a generated fleet
// (PW_PERF_SCALE_DB, PW_PERF_HOSTS=comma separated names): the median of 3 runs of each call.
func TestPerfHostPages(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetParkDays(30)
	if err := st.RefreshRollups(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	med := func(name string, f func() error) {
		var ds []time.Duration
		for i := 0; i < 4; i++ {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(t0))
		}
		ds = ds[1:]
		for i := range ds {
			for j := i + 1; j < len(ds); j++ {
				if ds[j] < ds[i] {
					ds[i], ds[j] = ds[j], ds[i]
				}
			}
		}
		t.Logf("%-40s %s", name, ds[1].Round(time.Millisecond))
	}
	for _, h := range []string{"host0001.example.org", "host0010.example.org"} {
		t.Logf("--- %s", h)
		med("HostTabs", func() error { _, err := st.HostTabsScoped(ctx, AllScope, h); return err })
		med("HostHeader", func() error { _, _, err := st.HostHeaderScoped(ctx, AllScope, h); return err })
		med("hostRebootPending", func() error { _, err := st.hostRebootPending(ctx, h); return err })
		med("HostFindingSummary", func() error { _, err := st.HostFindingSummaryScoped(ctx, AllScope, h, nil, nil); return err })
		med("HostFindingsPage", func() error {
			_, err := st.HostFindingsPageScoped(ctx, AllScope, h, HostFindFilter{}, 0, 50)
			return err
		})
		med("GetHost (full)", func() error { _, _, err := st.GetHostScoped(ctx, AllScope, h); return err })
		med("HostContainers", func() error { _, err := st.HostContainersScoped(ctx, AllScope, h); return err })
	}
	med("HostsPage", func() error { _, err := st.HostsPageScoped(ctx, AllScope); return err })
	med("rollups", func() error { _, err := st.rollups(ctx, AllScope); return err })
	rolls, _ := st.rollups(ctx, AllScope)
	med("listHosts", func() error { _, err := st.listHosts(ctx, AllScope, rolls); return err })
	med("ListUninventoried", func() error { _, err := st.ListUninventoriedScoped(ctx, AllScope); return err })
	med("hostStatus", func() error { _, err := st.hostStatus(ctx, AllScope, rolls); return err })
}
