package store

import (
	"context"
	"testing"
)

// CVEDescriptionScoped reads the stored advisory text from the read pool; the text
// is public data keyed by id, so the scope does not narrow it. An unknown id is "".
func TestCVEDescriptionScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	withDesc(t, s, "a1", "CVE-1", "GitLab before 17.1 allows RCE.")
	for _, sc := range []Scope{AllScope, {}} {
		if d, err := s.CVEDescriptionScoped(ctx, sc, "CVE-1"); err != nil || d != "GitLab before 17.1 allows RCE." {
			t.Errorf("description %q, %v", d, err)
		}
	}
	if d, err := s.CVEDescriptionScoped(ctx, AllScope, "CVE-NONE"); err != nil || d != "" {
		t.Errorf("unknown id: %q, %v", d, err)
	}
}
