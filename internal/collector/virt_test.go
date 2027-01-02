package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func TestOnceVirtContainer(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dpkg := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "ct", Groups: []string{"Linux"}},
			{ID: "2", Name: "vm", Groups: []string{"Linux"}},
			{ID: "3", Name: "garbage", Groups: []string{"Linux"}},
			{ID: "4", Name: "missing", Groups: []string{"Linux"}},
			{ID: "5", Name: "docker", Groups: []string{"Linux"}},
		},
		values: map[string]string{
			"1-" + KeyDpkg: dpkg, "1-" + KeyVirt: "lxc\n",
			"2-" + KeyDpkg: dpkg, "2-" + KeyVirt: "none",
			"3-" + KeyDpkg: dpkg, "3-" + KeyVirt: "LXC; drop table",
			"4-" + KeyDpkg: dpkg,
			"5-" + KeyDpkg: dpkg, "5-" + KeyVirt: "docker",
		},
	}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := st.HostVirtContainers(context.Background(), []string{"ct", "vm", "garbage", "missing", "docker"})
	if err != nil {
		t.Fatal(err)
	}
	// only a positive container type counts: none, garbage and missing are not containers
	if len(got) != 2 || got["ct"] != "lxc" || got["docker"] != "docker" {
		t.Errorf("containers: %v", got)
	}
	hs, _ := st.ListHosts(context.Background())
	for _, h := range hs {
		if h.Name == "garbage" && h.Rejected != 1 { // rejected like any bad item
			t.Errorf("garbage rejected=%d", h.Rejected)
		}
		if h.Name != "garbage" && h.Rejected != 0 {
			t.Errorf("%s rejected=%d", h.Name, h.Rejected)
		}
	}
	if n, err := st.ContainerHostCount(context.Background()); err != nil || n != 2 {
		t.Errorf("container host count %d %v", n, err)
	}
}

// Only a fresh value of a supported item may set a container type: an old
// "lxc" of a rebuilt VM must not downgrade its kernel findings.
func TestOnceVirtContainerStaleIsUnknown(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dpkg := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	old := time.Now().Add(-MaxItemAge - time.Hour)
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "fresh", Groups: []string{"Linux"}},
			{ID: "2", Name: "old", Groups: []string{"Linux"}},
			{ID: "3", Name: "unsup", Groups: []string{"Linux"}},
			{ID: "4", Name: "zero", Groups: []string{"Linux"}},
			{ID: "5", Name: "future", Groups: []string{"Linux"}},
		},
		values: map[string]string{
			"1-" + KeyDpkg: dpkg, "1-" + KeyVirt: "lxc",
			"2-" + KeyDpkg: dpkg, "2-" + KeyVirt: "lxc",
			"3-" + KeyDpkg: dpkg, "3-" + KeyVirt: "lxc",
			"4-" + KeyDpkg: dpkg, "4-" + KeyVirt: "lxc",
			"5-" + KeyDpkg: dpkg, "5-" + KeyVirt: "lxc",
		},
		unsupported: map[string]bool{"3-" + KeyVirt: true},
		clocks: map[string]time.Time{
			"2-" + KeyVirt: old,
			"4-" + KeyVirt: {},
			"5-" + KeyVirt: time.Now().Add(48 * time.Hour),
		},
	}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := st.HostVirtContainers(context.Background(), []string{"fresh", "old", "unsup", "zero", "future"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["fresh"] != "lxc" {
		t.Errorf("containers: %v (only the fresh value may count)", got)
	}
}

func TestOnceVirtMachine(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dpkg := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "vm", Groups: []string{"Linux"}},
			{ID: "2", Name: "phys", Groups: []string{"Linux"}},
			{ID: "3", Name: "garbage", Groups: []string{"Linux"}},
			{ID: "4", Name: "missing", Groups: []string{"Linux"}},
			{ID: "5", Name: "unsup", Groups: []string{"Linux"}},
			{ID: "6", Name: "old", Groups: []string{"Linux"}},
		},
		values: map[string]string{
			"1-" + KeyDpkg: dpkg, "1-" + KeyVirtMachine: "kvm\n",
			"2-" + KeyDpkg: dpkg, "2-" + KeyVirtMachine: "none",
			"3-" + KeyDpkg: dpkg, "3-" + KeyVirtMachine: "KVM; drop table",
			"4-" + KeyDpkg: dpkg,
			"5-" + KeyDpkg: dpkg, "5-" + KeyVirtMachine: "kvm",
			"6-" + KeyDpkg: dpkg, "6-" + KeyVirtMachine: "kvm",
		},
		unsupported: map[string]bool{"5-" + KeyVirtMachine: true},
		clocks:      map[string]time.Time{"6-" + KeyVirtMachine: time.Now().Add(-MaxItemAge - time.Hour)},
	}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHostNamesScoped(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hs {
		if h.VirtMachine != "" {
			got[h.Name] = h.VirtMachine
		}
	}
	// only a fresh, valid report counts: garbage, missing, unsupported and stale are unknown
	if len(got) != 2 || got["vm"] != "kvm" || got["phys"] != "none" {
		t.Errorf("machines: %v", got)
	}
	// the container type is independent of the machine type
	if cs, _ := st.HostVirtContainers(context.Background(), []string{"vm", "phys"}); len(cs) != 0 {
		t.Errorf("a machine type must not set a container type: %v", cs)
	}
}
