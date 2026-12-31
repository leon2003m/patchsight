package inventory

import "regexp"

// Arch Linux (pacman) item formats, see docs/ZABBIX-KEYS.md ("patchsight.pacman").
var (
	// rePacName: pacman package names (letters, digits and @ . _ + -, no leading dash or dot).
	rePacName = regexp.MustCompile(`^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$`)
	rePacArch = regexp.MustCompile(`^[a-z0-9_]+$`)
)

// Pacman origins of a package row.
const (
	PacmanRepo    = "repo"
	PacmanForeign = "foreign"
)

// PacmanList is the parsed patchsight.pacman item. Packages are all installed
// packages (the tracker matches the repository ones). Foreign are the packages
// that no sync database knows (AUR, self built): PatchSight has no advisory
// data for them. Every foreign package is also in Packages.
type PacmanList struct {
	Packages []Package
	Foreign  []OutOfDistro
	Rejected int
	// Absent: the host has no pacman ("@absent" is the only line). Nothing else is set.
	Absent bool
}

// ParsePacman parses the patchsight.pacman item: the header, then one row per
// installed package: name, version, architecture and origin (repo or foreign).
// A row that does not fit is dropped and counted (the collector then treats the
// list as incomplete, never as complete).
func ParsePacman(s string) (PacmanList, error) {
	t, err := decode(s)
	if err != nil {
		return PacmanList{}, err
	}
	return parsePacmanText(t)
}

// parsePacmanText is ParsePacman for a value that is already decoded.
func parsePacmanText(s string) (PacmanList, error) {
	type row struct {
		p       Package
		foreign bool
	}
	r, err := parse(s, "pacman", 4, func(f []string) (row, bool) {
		ok := match(rePacName, f[0]) && match(reVersion, f[1]) && match(rePacArch, f[2]) &&
			(f[3] == PacmanRepo || f[3] == PacmanForeign)
		// The source is the package itself: the tracker names binary packages.
		return row{Package{f[0], f[1], f[2], f[0], f[1]}, f[3] == PacmanForeign}, ok
	})
	out := PacmanList{Rejected: r.Rejected, Absent: r.Absent}
	if err != nil {
		return out, err
	}
	for _, x := range r.Items {
		out.Packages = append(out.Packages, x.p)
		if x.foreign {
			out.Foreign = append(out.Foreign, OutOfDistro{Name: x.p.Name, Version: x.p.Version, Origin: PacmanForeign})
		}
	}
	return out, nil
}

// ParsePacmanUpgradable parses the patchsight.pacman.upgradable item: the
// header, then name, current version and candidate version per row. The
// candidate has no origin suite (the field of the apt item stays empty).
func ParsePacmanUpgradable(s string) (Result[Upgradable], error) {
	return parseUpgradable3(s, "pacman-upgradable", rePacName)
}

// parseUpgradable3 reads an upgradable item of three fields (name, current, candidate) with the name rule re.
func parseUpgradable3(s, kind string, re *regexp.Regexp) (Result[Upgradable], error) {
	return parseWire(s, kind, 3, func(f []string) (Upgradable, bool) {
		ok := match(re, f[0]) && match(reVersion, f[1]) && match(reVersion, f[2])
		return Upgradable{Name: f[0], Current: f[1], Candidate: f[2]}, ok
	})
}
