package web

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

// An owner excluded by config is shown as excluded, not as a probe failure.
func TestCryptoHostReasonExcluded(t *testing.T) {
	t.Parallel()
	got := cryptoHostReason(store.CryptoHost{Status: store.CryptoHostExcluded})
	if !strings.Contains(got, "Excluded by config") {
		t.Errorf("reason %q", got)
	}
}
