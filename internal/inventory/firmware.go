package inventory

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Limits of the patchsight.firmware item (the agent script keeps well below them).
const (
	MaxFirmwareItems = 500
	maxFirmwareText  = 128
	maxFirmwareGUIDs = 8
	// FirmwareFormat is the only format version the parser reads.
	FirmwareFormat = 1
)

// ErrFirmwareFormat: the item is JSON but not format 1 (an agent newer than PatchSight).
var ErrFirmwareFormat = errors.New("inventory: firmware item has an unknown format version")

// Firmware component kinds. Each is one value of FirmwareItem.Kind.
const (
	FirmwareBIOS  = "bios"
	FirmwareBMC   = "bmc"
	FirmwareNIC   = "nic"
	FirmwareDisk  = "disk"
	FirmwareFwupd = "fwupd"
)

// FirmwareKinds lists the kinds the parser accepts, in display order.
var FirmwareKinds = []string{FirmwareBIOS, FirmwareBMC, FirmwareNIC, FirmwareDisk, FirmwareFwupd}

var (
	firmwareIDRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	firmwareVirtRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	firmwareGUIDRe = regexp.MustCompile(`^[0-9A-Fa-f-]{8,40}$`)
)

// FirmwareScan is the parsed patchsight.firmware item: the firmware versions one host reports about
// itself (docs/ZABBIX-KEYS.md, "firmware"). All text is untrusted.
type FirmwareScan struct {
	Format    int            `json:"format"`
	Generated string         `json:"generated"`
	Virtual   string         `json:"virtual"` // "" = physical (or not known, see Errors), else the hypervisor type
	System    FirmwareSystem `json:"system"`
	Items     []FirmwareItem `json:"items"`
	Errors    []string       `json:"errors"`

	// GeneratedAt is Generated, parsed.
	GeneratedAt time.Time `json:"-"`
}

// FirmwareSystem is the model of the machine from the DMI tables.
type FirmwareSystem struct {
	Vendor      string `json:"vendor"`
	Product     string `json:"product"`
	BoardVendor string `json:"board_vendor"`
	BoardName   string `json:"board_name"`
}

// FirmwareItem is one firmware component. Vendor, Model and Version are the seam for the matching
// of hardware CPEs: they are kept as the host reports them.
type FirmwareItem struct {
	Kind    string   `json:"kind"`
	ID      string   `json:"id"` // unique per host and kind: "bios", "bmc", "eth0", "nvme0", the fwupd device id
	Name    string   `json:"name"`
	Vendor  string   `json:"vendor"`
	Model   string   `json:"model"`
	Version string   `json:"version"`
	Date    string   `json:"date"`
	Source  string   `json:"source"` // dmi, ipmitool, fwupd, ethtool, sysfs, smartctl
	GUIDs   []string `json:"guids"`
}

// ParseFirmware parses the patchsight.firmware item: the header "#pw-v1 firmware" and one JSON
// document. A value of another format version, with a bad timestamp, an unknown kind, a bad id, an
// item without a version, a duplicate, a virtual host with items, or beyond the limits is rejected as
// a whole: the host is then not covered, never up to date. Text is cut to a safe length and control
// characters are removed.
func ParseFirmware(s string) (FirmwareScan, error) {
	return ParseAgent[FirmwareScan](s, "firmware", FirmwareFormat, ErrFirmwareFormat)
}

func (f *FirmwareScan) setGenerated(t time.Time) { f.GeneratedAt = t }

func (f *FirmwareScan) check() error {
	if len(f.Items) > MaxFirmwareItems || len(f.Errors) > 300 {
		return ErrTooManyRows
	}
	if f.Virtual != "" {
		if !firmwareVirtRe.MatchString(f.Virtual) {
			return fmt.Errorf("%w: firmware virtual", ErrBadHeader)
		}
		if len(f.Items) > 0 {
			return fmt.Errorf("%w: virtual host with firmware items", ErrBadHeader)
		}
	}
	seen := make(map[string]bool, len(f.Items))
	for i := range f.Items {
		it := &f.Items[i]
		valid := false
		for _, k := range FirmwareKinds {
			valid = valid || it.Kind == k
		}
		if !valid {
			return fmt.Errorf("%w: firmware kind", ErrBadHeader)
		}
		if !firmwareIDRe.MatchString(it.ID) {
			return fmt.Errorf("%w: firmware id", ErrBadHeader)
		}
		if strings.TrimSpace(printable(it.Version)) == "" {
			return fmt.Errorf("%w: firmware version", ErrBadHeader)
		}
		k := it.Kind + "/" + it.ID
		if seen[k] {
			return fmt.Errorf("%w: firmware duplicate", ErrBadHeader)
		}
		seen[k] = true
		if len(it.GUIDs) > maxFirmwareGUIDs {
			it.GUIDs = it.GUIDs[:maxFirmwareGUIDs]
		}
		for _, g := range it.GUIDs {
			if !firmwareGUIDRe.MatchString(g) {
				return fmt.Errorf("%w: firmware guid", ErrBadHeader)
			}
		}
	}
	return nil
}

// printable keeps the printable ASCII characters of s.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
}

// clip removes control characters and cuts every free text to a safe length.
func (f *FirmwareScan) clip() {
	cut := func(s *string) {
		v := strings.TrimSpace(printable(*s))
		if len(v) > maxFirmwareText {
			v = v[:maxFirmwareText]
		}
		*s = v
	}
	cut(&f.Virtual)
	cut(&f.System.Vendor)
	cut(&f.System.Product)
	cut(&f.System.BoardVendor)
	cut(&f.System.BoardName)
	for i := range f.Errors {
		cut(&f.Errors[i])
	}
	for i := range f.Items {
		it := &f.Items[i]
		for _, s := range []*string{&it.Name, &it.Vendor, &it.Model, &it.Version, &it.Date, &it.Source} {
			cut(s)
		}
	}
}
