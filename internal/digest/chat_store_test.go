package digest

import (
	"context"
	"testing"
)

func TestStoreChannelWeek(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	if w, err := st.DigestChannelWeek(ctx, "matrix"); err != nil || w != 0 {
		t.Fatalf("empty %d %v", w, err)
	}
	if err := st.SetDigestChannelWeek(ctx, "matrix", 2901, -1); err != nil {
		t.Fatal(err)
	}
	if w, _ := st.DigestChannelWeek(ctx, "matrix"); w != 2901 {
		t.Errorf("week %d", w)
	}
	// the mail week and the act-now total are not touched with actNow < 0
	if w, a, _ := st.DigestState(ctx); w != 0 || a != -1 {
		t.Errorf("mail state changed: %d %d", w, a)
	}
	if err := st.SetDigestChannelWeek(ctx, "matrix", 2902, 9); err != nil {
		t.Fatal(err)
	}
	if w, a, _ := st.DigestState(ctx); w != 0 || a != 9 {
		t.Errorf("state %d %d, want mail week 0 and act 9", w, a)
	}
}
