package collector

import (
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// moveToLegacy re-keys every value of the stale test environment from patchsight.* to the old
// patchwarden.* names (a host whose agent was not migrated). The OS key has no old name.
func moveToLegacy(e *staleEnv) {
	vals := map[string]string{}
	for k, v := range e.src.values {
		if rest, ok := strings.CutPrefix(k, "1-"+keyPrefix); ok {
			k = "1-" + legacyPrefix + rest
		}
		vals[k] = v
	}
	e.src.values = vals
}

func TestKeysNewOnly(t *testing.T) {
	e := newStaleEnv(t)
	e.src.clocks["1-"+KeyUpgradable] = e.now.Add(-MaxItemAge - time.Hour)
	h, s := e.run()
	if h.Packages != 1 || !slices.Equal(s.StaleItems, []string{KeyUpgradable}) {
		t.Fatalf("new keys: %+v %+v", h, s)
	}
}

func TestKeysOldOnlyFallback(t *testing.T) {
	e := newStaleEnv(t)
	moveToLegacy(e)
	h, s := e.run()
	if h.Packages != 1 || h.Upgradable != 1 || s.CoverageState != store.StateOK || len(s.StaleItems) != 0 {
		t.Fatalf("a host on the old keys must be read as before: %+v %+v", h, s)
	}
	// stale and truncated name the key the host really reports
	e.src.clocks["1-"+legacyPrefix+"apt.upgradable"] = e.now.Add(-MaxItemAge - time.Hour)
	e.src.values["1-"+legacyPrefix+"docker.containers"] = "no header"
	h, s = e.run()
	if !slices.Equal(s.StaleItems, []string{"patchwarden.apt.upgradable"}) || !slices.Equal(h.TruncatedItems, []string{"patchwarden.docker.containers"}) {
		t.Fatalf("old key names expected: stale=%v truncated=%v", s.StaleItems, h.TruncatedItems)
	}
}

func TestKeysBothPreferNew(t *testing.T) {
	e := newStaleEnv(t)
	const two = "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\ncurl\t7\tamd64\tcurl\t7\n"
	e.src.values["1-"+legacyPrefix+"dpkg"] = two
	e.src.values["1-"+legacyPrefix+"apt.upgradable"] = "#pw-v1 apt-upgradable\n"
	h, _ := e.run()
	if h.Packages != 1 || h.Upgradable != 1 {
		t.Fatalf("the new key must win on a host with both: %+v", h)
	}
	// new item stale: reported under the new name, the old value is not substituted
	e.src.clocks["1-"+KeyUpgradable] = e.now.Add(-MaxItemAge - time.Hour)
	_, s := e.run()
	if !slices.Equal(s.StaleItems, []string{KeyUpgradable}) {
		t.Fatalf("stale must name the new key: %v", s.StaleItems)
	}
	// new item without a value yet: the old item is used until the new one reports
	delete(e.src.values, "1-"+KeyDpkg)
	delete(e.src.clocks, "1-"+KeyUpgradable)
	h, _ = e.run()
	if h.Packages != 2 {
		t.Fatalf("fallback while the new item has no value: %+v", h)
	}
}
