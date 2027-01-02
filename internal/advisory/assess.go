package advisory

import (
	"sort"
	"strings"

	"patchsight/internal/store"
)

// Flags are the labels of an update. A release can have several: security and feature at the same time.
// Announce rule: a notice goes out when Security or Feature is set (Notable). A bug-fix-only update is quiet.
type Flags struct{ Security, Feature, Bugfix, Breaking bool }

// Notable reports whether the update is worth a notice: a security or a feature release.
func (f Flags) Notable() bool { return f.Security || f.Feature }

// Any reports whether at least one flag is set.
func (f Flags) Any() bool { return f.Security || f.Feature || f.Bugfix || f.Breaking }

func (f Flags) or(o Flags) Flags {
	return Flags{f.Security || o.Security, f.Feature || o.Feature, f.Bugfix || o.Bugfix, f.Breaking || o.Breaking}
}

// Labels are the chip texts of the set flags, in a fixed order.
func (f Flags) Labels() []string {
	var l []string
	if f.Security {
		l = append(l, "Security")
	}
	if f.Feature {
		l = append(l, "Feature")
	}
	if f.Bugfix {
		l = append(l, "Bug fix")
	}
	if f.Breaking {
		l = append(l, "Breaking")
	}
	return l
}

// Title is the text of the flags for a notice title, for example "Security + feature release".
func (f Flags) Title() string {
	labels := f.Labels()
	l := make([]string, 0, len(labels))
	for _, s := range labels {
		l = append(l, strings.ToLower(s))
	}
	if len(l) == 0 {
		return "Release"
	}
	t := strings.Join(l, " + ") + " release"
	return strings.ToUpper(t[:1]) + t[1:]
}

// The sources of a label.
const (
	SrcAdvisory = "advisory"
	SrcAI       = "AI (release notes)"
	SrcVersion  = "version number"
)

// FlagEvidence says why one flag is set, for one release.
type FlagEvidence struct {
	Flag, Source string // Flag is "security", "feature", "bugfix" or "breaking"
	Version      string // the release the quotes come from ("" = the whole update)
	Quotes       []string
	Unverified   bool // an AI security flag without a verified quote (kept: prefer false positives)
}

// Assessment is the result for one entry: what kinds of releases lie between the installed version and the
// latest one. It is display data and a notice filter, never a finding.
type Assessment struct {
	// Update is false when there is no update or the versions cannot be compared. The other fields are then empty.
	Update bool
	Flags  Flags
	// ByVersion: the flags come from the version number, because the notes are not analysed yet, the LLM is
	// off or failed, or there are no release notes. Never an empty result.
	ByVersion bool
	// Pending counts the releases whose notes are not analysed yet. Held: one of them was not even tried, so a
	// notice should wait for the analysis.
	Pending int
	Held    bool
	// NoNotes lists the releases that have no release notes.
	NoNotes []string
	// Cut lists the releases whose notes were too long to be read completely: what is not flagged is unknown.
	Cut []string
	// Summary is at most 2 lines about the new features, from the release notes.
	Summary  string
	Evidence []FlagEvidence
	// Kind is the old result by version number, always set when Update is true.
	Kind UpdateKind
}

const cutNotesText = "Release notes were too long and only the first part was read: a security fix further down may be missing."

// Notable reports whether the update is worth a notice: a security or a feature release, or one whose notes
// were not read completely (it cannot be called quiet).
func (a Assessment) Notable() bool { return a.Flags.Notable() || len(a.Cut) > 0 }

// CutText is the warning about notes that were read only in part ("" = none).
func (a Assessment) CutText() string {
	if len(a.Cut) == 0 {
		return ""
	}
	return cutNotesText
}

// Source describes where the labels come from, in words, for the UI and the notices.
func (a Assessment) Source() string {
	switch {
	case !a.Update:
		return ""
	case a.ByVersion && a.Pending > 0:
		return "by version number, notes not analysed yet"
	case a.ByVersion:
		return "by version number"
	}
	var advisory, ai, ver bool
	for _, e := range a.Evidence {
		switch e.Source {
		case SrcAdvisory:
			advisory = true
		case SrcAI:
			ai = true
		case SrcVersion:
			ver = true
		}
	}
	var parts []string
	if advisory {
		parts = append(parts, "advisory data")
	}
	if ai {
		parts = append(parts, "release notes read by the local AI")
	}
	if ver {
		parts = append(parts, "version number")
	}
	return strings.Join(parts, " and ")
}

func versionFlags(k UpdateKind) Flags {
	switch k {
	case KindSecurity:
		return Flags{Security: true}
	case KindFeature:
		return Flags{Feature: true}
	case KindBugfix:
		return Flags{Bugfix: true}
	default:
		// KindNone: no category, no flags
	}
	return Flags{}
}

func flagEvidence(flag string, f Flags) bool {
	switch flag {
	case "security":
		return f.Security
	case "feature":
		return f.Feature
	case "bugfix":
		return f.Bugfix
	}
	return f.Breaking
}

// Assess labels the update from installed to latest. fixed holds the "fixed in" versions of the advisories that
// affect the installed version. notes is the analysis state of the releases of the repository (nil: no release
// source, for example a package that only has a candidate of the package manager).
//
// Rules: an advisory fix version between installed and latest always sets Security, and the AI cannot remove
// it. The AI adds flags from the real release notes of EVERY release in (installed, latest]. While one of them
// is not analysed yet, or when nothing is known, the old version-number result is used and ByVersion is set.
func Assess(installed, latest string, fixed []string, notes []store.ReleaseNote) Assessment {
	kind := ClassifyUpdate(installed, latest, fixed)
	if kind == KindNone {
		return Assessment{}
	}
	out := Assessment{Update: true, Kind: kind}
	fallback := func() Assessment {
		out.Flags, out.ByVersion = versionFlags(kind), true
		out.Summary, out.Evidence = "", nil
		if kind == KindSecurity {
			out.Evidence = []FlagEvidence{{Flag: "security", Source: SrcAdvisory}}
		} else {
			for _, f := range out.Flags.Labels() {
				out.Evidence = append(out.Evidence, FlagEvidence{Flag: strings.ToLower(strings.ReplaceAll(f, " ", "")), Source: SrcVersion})
			}
		}
		return out
	}
	a, _ := ParseInstalledVersion(installed)
	b, _ := ParseVersion(latest)
	type rel struct {
		v Version
		n store.ReleaseNote
	}
	var inRange []rel
	haveLatest := false
	for _, n := range notes {
		v, err := ParseVersion(n.Version)
		if err != nil || v.pre != nil || a.Compare(v) >= 0 || v.Compare(b) > 0 {
			continue
		}
		inRange = append(inRange, rel{v, n})
		haveLatest = haveLatest || v.Compare(b) == 0
	}
	if !haveLatest { // nothing synced for this release yet: the notes are unknown
		return fallback()
	}
	sort.SliceStable(inRange, func(i, j int) bool { return inRange[i].v.Compare(inRange[j].v) > 0 }) // newest first
	var ai Flags
	var ev []FlagEvidence
	var lines []string
	for _, r := range inRange {
		switch r.n.State {
		case store.NotesNone:
			out.NoNotes = append(out.NoNotes, r.n.Version)
		case store.NotesDone:
			if r.n.Truncated {
				out.Cut = append(out.Cut, r.n.Version)
			}
			f := Flags{r.n.Security, r.n.Feature, r.n.Bugfix, r.n.Breaking}
			ai = ai.or(f)
			for _, e := range r.n.Evidence {
				if flagEvidence(e.Flag, f) {
					ev = append(ev, FlagEvidence{Flag: e.Flag, Source: SrcAI, Version: r.n.Version, Quotes: e.Quotes, Unverified: e.Unverified})
				}
			}
			if r.n.Feature && r.n.Summary != "" && len(lines) < 2 {
				for _, l := range strings.Split(r.n.Summary, "\n") {
					if len(lines) < 2 && strings.TrimSpace(l) != "" {
						lines = append(lines, strings.TrimSpace(l))
					}
				}
			}
		default:
			out.Pending++
			out.Held = out.Held || !r.n.Tried
		}
	}
	if out.Pending > 0 {
		return fallback()
	}
	flags := ai
	out.Evidence = ev
	// A release without notes (or with notes read only in part) has its version number too: the old result is
	// added, labelled as such.
	if len(out.NoNotes)+len(out.Cut) > 0 {
		vf := versionFlags(kind)
		for _, f := range vf.Labels() {
			if k := strings.ToLower(strings.ReplaceAll(f, " ", "")); k != "security" && !flagEvidence(k, flags) {
				out.Evidence = append(out.Evidence, FlagEvidence{Flag: k, Source: SrcVersion})
			}
		}
		flags = flags.or(Flags{Feature: vf.Feature, Bugfix: vf.Bugfix})
	}
	// The hard signal: an advisory fix in the range. The AI may add flags but never removes this one.
	if kind == KindSecurity {
		flags.Security = true
		out.Evidence = append(out.Evidence, FlagEvidence{Flag: "security", Source: SrcAdvisory})
	}
	if !flags.Any() { // the notes say nothing that fits a label: never an empty state
		return fallback()
	}
	sort.SliceStable(out.Evidence, func(i, j int) bool { return flagRank(out.Evidence[i].Flag) < flagRank(out.Evidence[j].Flag) })
	out.Flags = flags
	out.Summary = strings.Join(lines, "\n")
	return out
}

func flagRank(f string) int {
	switch f {
	case "security":
		return 0
	case "feature":
		return 1
	case "bugfix":
		return 2
	}
	return 3
}

// FlagText is the readable name of the flag of the evidence.
func (e FlagEvidence) FlagText() string {
	switch e.Flag {
	case "security":
		return "Security"
	case "feature":
		return "Feature"
	case "bugfix":
		return "Bug fix"
	}
	return "Breaking"
}

// SummaryLines splits Summary into its lines.
func (a Assessment) SummaryLines() []string {
	if a.Summary == "" {
		return nil
	}
	return strings.Split(a.Summary, "\n")
}
