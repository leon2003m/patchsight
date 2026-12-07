package collector

import (
	"slices"
	"testing"
	"time"
)

func TestKeysNewOnly(t *testing.T) {
	e := newStaleEnv(t)
	e.src.clocks["1-"+KeyUpgradable] = e.now.Add(-MaxItemAge - time.Hour)
	h, s := e.run()
	if h.Packages != 1 || !slices.Equal(s.StaleItems, []string{KeyUpgradable}) {
		t.Fatalf("new keys: %+v %+v", h, s)
	}
}
