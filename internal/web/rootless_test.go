package web

import "testing"

func TestRootlessContainer(t *testing.T) {
	for name, want := range map[string]string{"rootless.ci.web": "ci", "rootless.forgejo-runner.image-0123456789ab": "forgejo-runner", "web": "", "rootless.x": ""} {
		if got := rootlessContainer(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
