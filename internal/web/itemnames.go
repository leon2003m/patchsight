package web

import (
	"fmt"
	"strconv"

	"patchsight/internal/store"
)

// itemNames are the plain names of the inventory items the agent reports. The page shows the name and
// keeps the raw key in a detail line (an admin looks for the key in Zabbix).
var itemNames = map[string]string{
	"patchsight.dpkg":              "installed packages (dpkg, rpm or pacman)",
	"patchsight.apt.upgradable":    "pending updates (apt, dnf or zypper)",
	"patchsight.docker.containers": "container list",
	"patchsight.dpkg.origin":       "package origins (dpkg, rpm or pacman)",
	"patchsight.lang":              "language packages",
	"patchsight.crypto.host":       "cryptography scan of the host",
	"patchsight.sandboxed":         "snaps, flatpaks and AppImages",
	"patchsight.firmware":          "firmware scan of the host",
	"patchsight.kmod":              "kernel module list of the host",
	"patchsight.reboot.required":   "reboot flag",
	"patchsight.agent.bundle":      "agent script fingerprint",
	"patchsight.unmanaged.files":   "files outside the package manager",
	"patchsight.unmanaged.procs":   "programs outside the package manager",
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

// cutTexts returns one plain sentence for each reason why the item is incomplete (with the action that fixes it).
// An item without a stored reason (a row stored before the reasons existed) gets no sentence: the page then
// shows the general text.
func cutTexts(item string, cuts []store.ItemCut) []string {
	var out []string
	for _, c := range cuts {
		if c.Item != item {
			continue
		}
		var t string
		switch c.Code {
		case store.CutZabbixLimit:
			t = fmt.Sprintf("Zabbix cut the value off: it has %s bytes and the text limit is 65,535 bytes. Send it compressed (pw-compress.sh in the item key, docs/ZABBIX-KEYS.md) or make the list smaller.", thousands(c.N))
		case store.CutTooLarge:
			t = fmt.Sprintf("The value has %s bytes. That is more than PatchSight reads (4 MiB). Make the list on the host smaller.", thousands(c.N))
		case store.CutAgentCap:
			if c.N > 0 {
				t = fmt.Sprintf("The agent stopped at its cap after %s paths. Some paths are not in the list. Update the agent scripts (docs/ZABBIX-KEYS.md): new scripts merge a long list into folders and lose nothing.", thousands(c.N))
			} else {
				t = "The agent stopped at its cap. Some paths are not in the list. Update the agent scripts (docs/ZABBIX-KEYS.md): new scripts merge a long list into folders and lose nothing."
			}
		case store.CutAgentTime:
			t = fmt.Sprintf("The agent search of the home and temporary folders ran out of time (15 seconds) after %s paths. Remove big trees there or reduce the load on the host.", thousands(c.N))
		case store.CutUnreadableCap:
			t = fmt.Sprintf("More paths could not be read than the agent lists (%s are listed). Turn on the root helper (docs/INSTALL.md, \"Root helper\").", thousands(c.N))
		case store.CutDecode:
			t = "The compressed value is damaged (base64 or gzip). Run pw-compress.sh by hand on the host and check the latest value of the item in Zabbix."
		case store.CutNoHeader:
			t = "The value has no valid #pw-v1 header. The script on the host may be old or may have failed. Run install.sh or the agent playbook again and check the latest value of the item in Zabbix."
		case store.CutAgentFailed:
			t = "The agent script failed on the host. Run it by hand as the zabbix user and read its error text."
		case store.CutRejected:
			t = "PatchSight rejected the whole value (for example too many lines). Check the latest value of the item in Zabbix and the PatchSight log."
		case store.CutBadLines:
			if item == "patchsight.apt.upgradable" {
				t = fmt.Sprintf("%s row%s of the update list could not be read (for example a package name or version with characters that PatchSight does not accept). The number of pending updates is unknown. Check the latest value of the item in Zabbix and the PatchSight log.", thousands(c.N), plural(c.N))
				break
			}
			t = fmt.Sprintf("%s line%s could not be read. Such an entry is never scanned. Update the agent scripts and check the latest value of the item in Zabbix.", thousands(c.N), plural(c.N))
		case store.CutUnreadable:
			t = fmt.Sprintf("The agent user cannot read %s path%s (listed below). Turn on the root helper (docs/INSTALL.md, \"Root helper\") or check them by hand.", thousands(c.N), plural(c.N))
		case store.CutRootHelper:
			t = "The root helper is switched on but has no usable result, so root-only folders may not be scanned. Run patchsight doctor for the reason (docs/INSTALL.md, \"Root helper\")."
		case store.CutEmptyList:
			t = "The package list has no rows. This is no real host of this package manager. Check the package manager on the host."
		case store.CutAbsent:
			t = "The agent says that the package manager is not on the host. Check which package item the host should use."
		default:
			continue
		}
		out = append(out, t)
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
