package assetfeed

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// An empty full result does not replace cached CVEs.
func TestRunnerEmptyFullResultKeepsCache(t *testing.T) {
	e := newEnv(t, gate("g", ""))
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(context.Background())
	*e.clock = e.clock.Add(maxIncremental + time.Hour)
	e.fake.body = nvdJSON(0)
	e.r.Once(context.Background())
	if fs := findings(t, e); len(fs) != 1 {
		t.Errorf("findings lost: %v", fs)
	}
	states, _ := e.st.AssetFeedStates(context.Background(), store.AllScope)
	if s := states["nvd:a:acme:gate"]; s.Error == "" {
		t.Errorf("no failure recorded: %+v", s)
	}
}

// An entry without configuration data keeps the known ranges; an unknown one is "assess", not clean.
func TestRunnerEntryWithoutConfigurations(t *testing.T) {
	const bare = `{"cve":{"id":%s,"lastModified":"2026-11-01T00:00:00.000"}}`
	entry := func(id string) string { return strings.Replace(bare, "%s", `"`+id+`"`, 1) }
	e := newEnv(t, gate("g", "2.5"))
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(context.Background())
	for _, step := range []struct {
		name string
		age  int
	}{{"incremental", 0}, {"full", 1}} {
		*e.clock = e.clock.Add(e.r.Refresh + time.Minute)
		if step.age == 1 {
			*e.clock = e.clock.Add(maxIncremental)
		}
		e.fake.body = nvdJSON(2, entry("CVE-2026-1111"), entry("CVE-2026-2222"))
		e.r.Once(context.Background())
		fs := findings(t, e)
		if fs["g/CVE-2026-1111/nvd"].State != store.AssetAffected || fs["g/CVE-2026-2222/nvd"].State != store.AssetAssess {
			t.Errorf("%s: %v", step.name, fs)
		}
	}
}
