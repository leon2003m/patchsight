package store

import (
	"context"
	"testing"
)

func TestCoverageGitState(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if _, ok, err := s.CoverageGitState(ctx); ok || err != nil {
		t.Fatalf("fresh database: %v %v", ok, err)
	}
	if err := s.SaveCoverageGit(ctx, ""); err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.CoverageGitState(ctx)
	if !ok || err != nil || st.LastOK == "" || st.Error != "" {
		t.Fatalf("%+v %v %v", st, ok, err)
	}
	good := st.LastOK
	if err := s.SaveCoverageGit(ctx, "not found"); err != nil {
		t.Fatal(err)
	}
	st, _, _ = s.CoverageGitState(ctx)
	if st.Error != "not found" || st.LastOK != good {
		t.Fatalf("%+v", st)
	}
}
