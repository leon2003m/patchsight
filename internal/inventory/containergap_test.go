package inventory

import (
	"os"
	"strings"
	"testing"
)

func gapFailure(msg string) string {
	return msg + "\npw-docker-containers.sh failed with exit status 3\n"
}

func TestContainerGap(t *testing.T) {
	const noSnap = "rootless Podman without a current snapshot (users: forgejo-runner): enable pw-podman-user-snapshot@<user>.timer"
	const oldNoProxy = "container runtime present (binary podman) but no PatchSight Docker socket proxy at /run/x: containers cannot be inventoried"
	for name, tc := range map[string]struct{ wire, gap, users string }{
		"no snapshot":             {gapFailure(noSnap), GapRootlessNoSnapshot, "forgejo-runner"},
		"two users":               {gapFailure(strings.Replace(noSnap, "forgejo-runner", "a,b.c", 1)), GapRootlessNoSnapshot, "a,b.c"},
		"hostile user names":      {gapFailure(strings.Replace(noSnap, "forgejo-runner", "<script>", 1)), GapRootlessNoSnapshot, ""},
		"rootless and root":       {gapFailure(noSnap + "\nroot also runs Podman: set pw_podman_proxy=true"), GapPodmanNotSetUp, "forgejo-runner"},
		"unknown who":             {gapFailure("Podman without a PatchSight list (binary podman): if a user ..."), GapPodmanNotSetUp, ""},
		"root without proxy":      {gapFailure("Podman run by root has no PatchSight Docker socket proxy at /run/x: set"), GapPodmanNotSetUp, ""},
		"old agent, rootless":     {gapFailure("rootless Podman is not supported (container of user ID 1000): x"), GapRootlessNoSnapshot, ""},
		"old agent, idle":         {gapFailure(oldNoProxy), GapPodmanNotSetUp, ""},
		"mixed":                   {gapFailure("Docker and Podman containers both run: one proxy lists only one of them"), GapMixedEngines, ""},
		"docker without proxy":    {gapFailure(strings.Replace(oldNoProxy, "podman", "docker", 1)), "", ""},
		"other script":            {noSnap + "\npw-dpkg.sh failed with exit status 3\n", "", ""},
		"other exit status":       {noSnap + "\npw-docker-containers.sh failed with exit status 1\n", "", ""},
		"cut value":               {"#pw-v1 docker\n" + strings.Repeat("x", TruncatedAtBytes), "", ""},
		"real list, hostile name": {"#pw-v1 docker\n" + noSnap + "\npw-docker-containers.sh failed with exit status 3\n", "", ""},
	} {
		if gap, users := ContainerGap(tc.wire); gap != tc.gap || users != tc.users {
			t.Errorf("%s: %q %q, want %q %q", name, gap, users, tc.gap, tc.users)
		}
	}
}

func TestContainerGapStep(t *testing.T) {
	if s := ContainerGapStep(GapRootlessNoSnapshot, "ci"); !strings.Contains(s, "pw-podman-user-snapshot@ci.timer") || strings.Contains(s, "pw_podman_proxy=true") {
		t.Errorf("rootless step: %q", s)
	}
	if s := ContainerGapStep(GapPodmanNotSetUp, ""); !strings.Contains(s, "pw_podman_rootless_users") || !strings.Contains(s, "pw_podman_proxy=true") {
		t.Errorf("both steps: %q", s)
	}
	if ContainerGapStep("", "") != "" {
		t.Error("step without a gap")
	}
}

// The server recognizes the agent by its error texts: a changed text must fail here.
func TestContainerGapTextsMatchAgentScript(t *testing.T) {
	b, err := os.ReadFile("../../lab/agent/pw-docker-containers.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"rootless Podman without a current snapshot (users: $rootless_missing)`, `"root also runs Podman:`,
		`"Podman without a PatchSight list ($found)`, `"Podman run by root has no PatchSight Docker socket proxy at `,
		`"Docker and Podman containers both run:`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("pw-docker-containers.sh no longer has %s: update ContainerGap", s)
		}
	}
}
