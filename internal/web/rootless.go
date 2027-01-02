package web

import "strings"

// rootlessContainer returns the user of a row of a rootless Podman snapshot, "" for every other row. The agent
// names such a row "rootless.<user>.<name>", with dots of the user name as "_" and then "-u<uid>" (lab/agent/pw-docker-containers.sh).
func rootlessContainer(name string) string {
	rest, ok := strings.CutPrefix(name, "rootless.")
	if !ok {
		return ""
	}
	user, _, ok := strings.Cut(rest, ".")
	if !ok {
		return ""
	}
	return user
}
