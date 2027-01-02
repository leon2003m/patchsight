package inventory

import "regexp"

// Alpine Linux (apk) item formats, see docs/ZABBIX-KEYS.md ("patchsight.apk").

// FormatAPK is the package family of an Alpine Linux host (OS.PackageFormat).
const FormatAPK = "apk"

// ParseApk parses the patchsight.apk item: the header, then one row per installed package:
// name, version, architecture and origin (the source package the Alpine advisories name; the
// package itself when the database has none). A row that does not fit is dropped and counted (the
// collector then treats the list as incomplete). "@absent" is the only line on a host without the
// apk database.
func ParseApk(wire string) (Result[Package], error) {
	return parseWire(wire, "apk", 4, apkRow)
}

// ParseApkUpgradable parses the patchsight.apk.upgradable item: the header, then name, current
// version and candidate version per row. The candidate has no origin suite (the field of the apt
// item stays empty).
func ParseApkUpgradable(wire string) (Result[Upgradable], error) {
	return parseUpgradable3(wire, "apk-upgradable", reRpmName)
}

// OSAlpine is the OS id of an Alpine Linux host or image (Trivy's own family name).
const OSAlpine = "alpine"

var reAlpine = regexp.MustCompile(`^Alpine Linux v([0-9]{1,2}\.[0-9]{1,2})$`)

// apkRow validates one row of an apk package list: name, version, architecture and the origin (the source
// package, empty = the package is its own origin). The origin is what the Alpine advisories name.
func apkRow(f []string) (Package, bool) {
	ok := match(reRpmName, f[0]) && match(reVersion, f[1]) && match(reRpmArch, f[2]) && (f[3] == "" || match(reRpmName, f[3]))
	origin, ver := f[3], f[1]
	if origin == "" {
		origin = f[0]
	}
	return Package{Name: f[0], Version: f[1], Arch: f[2], SourceName: origin, SourceVersion: ver}, ok
}
