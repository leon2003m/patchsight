package store

import (
	"context"

	"patchsight/internal/inventory"
)

// CanonicalPackageKind maps an input value of a package kind to the stored one. "dpkg" and "deb" were
// the values of the OS packages of every host, so old links and clients still work. "rpm", "apk" and
// "pacman" are what the output names OS packages (DisplayEcosystem), so a client can send them back.
func CanonicalPackageKind(kind string) string {
	switch kind {
	case "dpkg", inventory.FormatDeb, inventory.FormatRPM, inventory.FormatAPK, "pacman":
		return PackageKindOS
	}
	return kind
}

// DisplayEcosystem is the ecosystem as users and API clients see it for a row of a host with the
// package format: the format ("deb", "rpm", "apk", "pacman") for an OS package, else eco itself.
// An unknown format stays "os": nothing is called deb that is not known to be.
func DisplayEcosystem(eco, format string) string {
	if eco != EcoOS || format == "" {
		return eco
	}
	return format
}

// HostPackageFormatsScoped returns inventory.OS.EcosystemName of each of the given hosts (one
// query). A host outside sc, one that no longer exists, or one whose last scan failed (its kept
// findings may be from before an OS change) has EcoOS. This is the format of the current findings
// only: history rows keep "os", the format at their time is not stored.
func (s *Store) HostPackageFormatsScoped(ctx context.Context, sc Scope, hosts []string) (map[string]string, error) {
	out := make(map[string]string, len(hosts))
	for _, h := range hosts {
		out[h] = EcoOS
	}
	if len(hosts) == 0 {
		return out, nil
	}
	err := s.eachHostOS(ctx, `SELECT h.name, h.os_id FROM hosts h LEFT JOIN scan_state st ON st.host=h.name
 WHERE h.name IN (SELECT value FROM json_each(?1)) AND COALESCE(st.ok,1)=1 AND (?2='`+allJSON+`' OR h.tenant_id IN (SELECT value FROM json_each(?2)))`,
		sc, hosts, func(name, osID string) { out[name] = inventory.OS{ID: osID}.EcosystemName() })
	if err != nil {
		return nil, err
	}
	return out, nil
}
