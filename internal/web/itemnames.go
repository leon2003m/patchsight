package web

import "strconv"

// itemNames are the plain names of the inventory items the agent reports. The page shows the name and
// keeps the raw key in a detail line (an admin looks for the key in Zabbix).
var itemNames = map[string]string{
	"patchsight.dpkg":              "installed packages",
	"patchsight.apt.upgradable":    "pending updates (apt)",
	"patchsight.docker.containers": "container list",
	"patchsight.dpkg.origin":       "package origins",
	"patchsight.lang":              "language packages",
	"patchsight.crypto.host":       "crypto scan of the host",
	"patchsight.firmware":          "firmware scan of the host",
	"patchsight.reboot.required":   "reboot flag",
	"patchsight.unmanaged.files":   "files outside dpkg",
	"patchsight.unmanaged.procs":   "programs outside dpkg",
	"patchsight.virt.container":    "container type",
	"patchsight.virt.machine":      "machine type",
	"system.sw.os.get":             "operating system",
}

// itemName is the plain name of an item key; an unknown key is shown as it is.
func itemName(key string) string {
	if n, ok := itemNames[key]; ok {
		return n
	}
	return key
}

// thousands writes n with a comma between the thousands (4438 becomes 4,438).
func thousands(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}
