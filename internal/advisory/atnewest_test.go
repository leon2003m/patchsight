package advisory

import (
	"testing"

	"patchsight/internal/store"
)

func TestAtNewestRelease(t *testing.T) {
	for _, c := range []struct {
		installed, latest string
		want              bool
	}{
		{"3.1.0", "v3.1.0", true},
		{"3.1", "v3.1.0", true},
		{"3.1", "v3.1.4", false},
		{"3.2.0", "v3.1.0", false},
		{"", "v3.1.0", false},
		{"3.1.0", "nightly", false},
	} {
		m := store.MainSoftware{Compare: c.installed, Release: &store.AppRelease{Latest: c.latest}}
		if got := AtNewestRelease(m); got != c.want {
			t.Errorf("AtNewestRelease(%q, %q) = %v, want %v", c.installed, c.latest, got, c.want)
		}
	}
	if AtNewestRelease(store.MainSoftware{Compare: "1.0"}) {
		t.Error("no release must be false")
	}
}
