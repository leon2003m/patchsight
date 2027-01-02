package store

import "testing"

func TestNotFullyCoveredIncludesFreshGaps(t *testing.T) {
	h := HostSummary{Scanned: true, Rollout: RolloutOK, Coverage: Coverage{
		OriginState: StateOK, FilesState: StateOK, ProcsState: StateOK, DockerState: StateOK, LangState: StateOK,
	}}
	if h.MatchesState(StateFilterNotFull) {
		t.Fatal("complete host included")
	}
	h.ContainersNotScanned = 1
	if h.DataState() != "fresh" || !h.MatchesState(StateFilterNotFull) {
		t.Fatal("fresh host with unscanned container excluded")
	}
}
