package fixplan

import (
	"strings"

	"patchsight/internal/apkver"
	"patchsight/internal/rpmver"
	"patchsight/internal/store"
)

// CompareRpm compares two RPM versions "[epoch:]version-release" (see package rpmver).
func CompareRpm(a, b string) int { return rpmver.Compare(a, b) }

// versionCompare returns the version comparison of the package manager of a
// host: RPM for dnf and zypper hosts, dpkg's otherwise (also without host data).
func versionCompare(apt *store.HostApt) func(a, b string) int {
	if apt != nil && apt.Manager == store.ManagerApk {
		return apkver.Compare
	}
	if apt != nil && apt.Manager != "" {
		return CompareRpm
	}
	return CompareDeb
}

// installCommand is the copyable command that upgrades the packages with the
// package manager of the host. dnf upgrade and zypper update only touch
// packages that are installed, like apt-get install --only-upgrade.
func installCommand(apt *store.HostApt, pkgs []string) string {
	list := strings.Join(pkgs, " ")
	switch {
	case apt != nil && apt.Manager == store.ManagerApk:
		return "apk update && apk upgrade " + list
	case apt != nil && apt.Manager == store.ManagerZypper:
		return "zypper refresh && zypper update " + list
	case apt != nil && apt.Manager == store.ManagerDnf:
		return "dnf upgrade --refresh " + list
	}
	return "apt-get update && apt-get install --only-upgrade " + list
}
