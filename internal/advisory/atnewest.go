package advisory

import "patchsight/internal/store"

// AtNewestRelease reports that the installed version of a main software entry is the latest release of its
// repository. Anything that cannot be compared is false. It is the rule of store.SyncUpstreamWait.
func AtNewestRelease(m store.MainSoftware) bool {
	if m.Release == nil {
		return false
	}
	a, err := ParseInstalledVersion(m.Compare)
	if err != nil {
		return false
	}
	b, err := ParseVersion(m.Release.Latest)
	return err == nil && b.pre == nil && a.Compare(b) == 0
}
