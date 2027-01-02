package collector

import (
	"slices"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const gapTail = "\npw-docker-containers.sh failed with exit status 3\n"

// A deliberate "not covered" of the agent is its own reason, never a cut value.
func TestContainerGapIsNotTruncated(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyDocker] = "rootless Podman without a current snapshot (users: ci): enable it" + gapTail
	h, s := e.run()
	if h.DockerState != store.StateNotCovered || h.DockerGap != inventory.GapRootlessNoSnapshot || h.DockerGapUsers != "ci" ||
		len(s.TruncatedItems) != 0 || s.CoverageState != store.StateUnknown || len(e.reasons(KeyDocker)) != 0 {
		t.Errorf("gap: %+v items %v state %s", h.Coverage, s.TruncatedItems, s.CoverageState)
	}
	// With the snapshot the host is covered.
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\n"
	if h, _ := e.run(); h.DockerState != store.StateOK || h.DockerGap != "" || h.DockerGapUsers != "" {
		t.Errorf("list: %+v", h.Coverage)
	}
	// A really cut value is still "truncated".
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\n" + string(make([]byte, inventory.TruncatedAtBytes))
	if h, s := e.run(); h.DockerGap != "" || !slices.Equal(s.TruncatedItems, []string{KeyDocker}) || s.CoverageState != store.StateUnknown {
		t.Errorf("cut value: gap %q %v %s", h.DockerGap, s.TruncatedItems, s.CoverageState)
	}
}
