package digest

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/store"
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

func TestStoreTryAndLost(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	if got, err := st.DigestTry(ctx, "email"); err != nil || got.Tries != 0 || got.Week != 0 {
		t.Fatalf("empty %+v %v", got, err)
	}
	want := store.DigestTry{Week: 2901, Tries: 3, Last: time.Date(2026, 12, 7, 9, 30, 0, 0, time.UTC)}
	if err := st.SetDigestTry(ctx, "email", want); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.DigestTry(ctx, "email"); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got, _ := st.DigestTry(ctx, "matrix"); got.Tries != 0 {
		t.Errorf("channels share the state: %+v", got)
	}
	if w, _ := st.DigestLost(ctx, "email"); w != 0 {
		t.Errorf("lost = %d before it was set", w)
	}
	if err := st.SetDigestLost(ctx, "email", 2901); err != nil {
		t.Fatal(err)
	}
	if w, _ := st.DigestLost(ctx, "email"); w != 2901 {
		t.Errorf("lost = %d", w)
	}
	// the sent week is untouched
	if w, a, _ := st.DigestState(ctx); w != 0 || a != -1 {
		t.Errorf("mail state changed: %d %d", w, a)
	}
}
