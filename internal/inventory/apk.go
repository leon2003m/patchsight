package inventory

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
