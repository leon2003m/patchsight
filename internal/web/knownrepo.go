package web

import (
	"context"

	"patchsight/internal/knownrepo"
	"patchsight/internal/store"
)

// Known third-party repositories (internal/knownrepo): a label next to the origin of a package
// source. The label changes nothing about coverage. A package that is matched to NVD
// ([inventory] third_party_match) also gets the text that says what covers it, or why not.

// knownTag is the label of a known source and the vendor's advisory page (may be empty).
type knownTag struct{ Label, Advisory string }

func tagOf(src *knownrepo.Source) *knownTag {
	if src == nil {
		return nil
	}
	return &knownTag{Label: src.Label(), Advisory: src.Advisory}
}

// knownSources matches the rows of the source list, keyed by the source name.
func (s *Server) knownSources(rows []store.SourceRow) map[string]*knownTag {
	out := map[string]*knownTag{}
	for _, r := range rows {
		if t := tagOf(s.knownRepos.Match(r.RawOrigin, r.Label, r.Repo)); t != nil {
			out[r.Source] = t
		}
	}
	return out
}

// markKnownSoftware sets Known on the "outside" rows of a host whose source is in the list.
func (s *Server) markKnownSoftware(ctx context.Context, sc store.Scope, host string, rows []store.SoftwareRow) {
	outside := false
	for _, r := range rows {
		outside = outside || r.Kind == "outside"
	}
	if !outside {
		return
	}
	ood, err := s.store.HostOutOfDistroScoped(ctx, sc, host)
	if err != nil {
		s.log.Error("host out of distro", "err", err)
		return
	}
	byName := make(map[string]int, len(ood))
	for i, p := range ood {
		byName[p.Name] = i
	}
	cover, err := s.store.HostThirdPartyCoverageScoped(ctx, sc, host)
	if err != nil {
		s.log.Error("host third-party coverage", "err", err)
		return
	}
	for i := range rows {
		if rows[i].Kind != "outside" {
			continue
		}
		if j, ok := byName[rows[i].Name]; ok {
			p := ood[j]
			if src := s.knownRepos.MatchPackage(p.Name, p.Origin, p.Label, p.Repo); src != nil {
				rows[i].Known = src.Label()
				if c, ok := cover[[2]string{rows[i].Name, rows[i].Version}]; ok {
					rows[i].Known += "; " + c.Text
				}
			}
		}
	}
}
