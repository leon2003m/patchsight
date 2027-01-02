package inventory

import (
	"regexp"
	"strings"
)

// Container gaps: deliberate "not covered" failures of pw-docker-containers.sh. The host runs, or looks like it
// runs, containers that the agent cannot list in its current setup. This is neither a cut value nor an empty list.
const (
	// GapRootlessNoSnapshot: rootless Podman, and a user has no current snapshot.
	GapRootlessNoSnapshot = "rootless-podman-no-snapshot"
	// GapPodmanNotSetUp: Podman, and the agent cannot say if root or a user runs it (or both do).
	GapPodmanNotSetUp = "podman-not-set-up"
	GapMixedEngines   = "mixed-engines"
)

var (
	// gapUsersRe: the user names in the message of the agent. Only this bounded shape is taken from the value.
	gapUsersRe = regexp.MustCompile(`^rootless Podman without a current snapshot \(users: ([A-Za-z0-9_.-]{1,64}(?:,[A-Za-z0-9_.-]{1,64}){0,7})[,)]`)
	// oldNoProxyRe: agent scripts before the per-user snapshot, on a host where the script names Podman. The
	// script tried the docker binary first, so a host with Docker names Docker.
	oldNoProxyRe = regexp.MustCompile(`^container runtime present \((binary (/[a-z/]+/)?podman|process (podman|conmon)|socket /run/podman/podman\.sock)\) but no PatchSight Docker socket proxy at `)
)

// ContainerGap returns the gap code of a failed docker item value, "" = no container gap (another failure, or a
// real value), and the users without a snapshot (comma separated, "" = not known). The texts are those of
// lab/agent/pw-docker-containers.sh (containergap_test.go pins them).
func ContainerGap(wire string) (gap, users string) {
	script, status, ok := AgentFailure(wire)
	if !ok || script != "pw-docker-containers.sh" || status != "3" {
		return "", ""
	}
	for _, l := range strings.Split(wire, "\n") {
		switch {
		case strings.HasPrefix(l, "rootless Podman without a current snapshot ("):
			gap = GapRootlessNoSnapshot
			if m := gapUsersRe.FindStringSubmatch(l); m != nil {
				users = m[1]
			}
		case strings.HasPrefix(l, "root also runs Podman:"), strings.HasPrefix(l, "Podman without a PatchSight list ("),
			strings.HasPrefix(l, "Podman run by root has no PatchSight Docker socket proxy at "), oldNoProxyRe.MatchString(l):
			gap = GapPodmanNotSetUp
		case strings.HasPrefix(l, "rootless Podman is not supported ("), strings.HasPrefix(l, "rootless Podman containers run (user ID "):
			gap = GapRootlessNoSnapshot // agent scripts before the per-user snapshot
		case strings.HasPrefix(l, "Docker and Podman containers both run:"):
			gap = GapMixedEngines
		}
	}
	return gap, users
}

// ContainerGapText is the fixed UI text of a gap code.
func ContainerGapText(gap string) string {
	switch gap {
	case GapRootlessNoSnapshot:
		return "rootless Podman without a snapshot"
	case GapPodmanNotSetUp:
		return "Podman is not set up for PatchSight"
	case GapMixedEngines:
		return "Docker and Podman on one host"
	}
	return gap
}

// ContainerGapStep is what the operator does about a gap ("" for no gap). users: see ContainerGap.
func ContainerGapStep(gap, users string) string {
	unit := "pw-podman-user-snapshot@<user>.timer"
	if users != "" {
		var units []string
		for _, u := range strings.Split(users, ",") {
			units = append(units, "pw-podman-user-snapshot@"+u+".timer")
		}
		unit = strings.Join(units, " and ")
	}
	rootless := "Enable " + unit + ": set pw_podman_rootless_users in playbooks/agent-install.yml and run it. If the unit is on, read its journal."
	switch gap {
	case GapRootlessNoSnapshot:
		return rootless
	case GapPodmanNotSetUp:
		return "If a user runs rootless Podman: " + rootless + " If root runs Podman: set pw_podman_proxy=true in playbooks/agent-install.yml and run it."
	case GapMixedEngines:
		return "PatchSight cannot list Docker and rootful Podman of one host. Move the containers to one engine, or stop the Podman containers of root."
	}
	return ""
}
