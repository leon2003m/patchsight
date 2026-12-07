package chatbot

import (
	"fmt"
	"testing"
	"time"
)

// prune keeps the newest maxStateCVEs NVD entries and the newest maxStateArts articles (by their
// own timestamp) and leaves a state under the limits alone.
func TestPruneKeepsTheNewest(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := &State{d: stateData{CVEs: map[string]cveEntry{}, Articles: map[string]ArticleEntry{}}}
	for i := 0; i < maxStateCVEs; i++ {
		s.d.CVEs[fmt.Sprint("c", i)] = cveEntry{FetchedAt: base.Add(time.Duration(i) * time.Minute)}
	}
	for i := 0; i < maxStateArts; i++ {
		s.d.Articles[fmt.Sprint("a", i)] = ArticleEntry{At: base.Add(time.Duration(i) * time.Minute)}
	}
	s.prune()
	if len(s.d.CVEs) != maxStateCVEs || len(s.d.Articles) != maxStateArts {
		t.Fatalf("at the limit nothing goes: %d %d", len(s.d.CVEs), len(s.d.Articles))
	}
	// 7 newer CVEs and 3 newer articles push out the 7 and 3 oldest
	for i := 0; i < 7; i++ {
		s.d.CVEs[fmt.Sprint("new-c", i)] = cveEntry{FetchedAt: base.Add(time.Duration(maxStateCVEs+i) * time.Minute)}
	}
	for i := 0; i < 3; i++ {
		s.d.Articles[fmt.Sprint("new-a", i)] = ArticleEntry{At: base.Add(time.Duration(maxStateArts+i) * time.Minute)}
	}
	s.prune()
	if len(s.d.CVEs) != maxStateCVEs || len(s.d.Articles) != maxStateArts {
		t.Fatalf("pruned to the limits: %d %d", len(s.d.CVEs), len(s.d.Articles))
	}
	for i := 0; i < 7; i++ {
		if _, ok := s.d.CVEs[fmt.Sprint("c", i)]; ok {
			t.Errorf("old CVE c%d kept", i)
		}
		if _, ok := s.d.CVEs[fmt.Sprint("new-c", i)]; !ok {
			t.Errorf("new CVE %d dropped", i)
		}
	}
	for i := 0; i < 3; i++ {
		if _, ok := s.d.Articles[fmt.Sprint("a", i)]; ok {
			t.Errorf("old article a%d kept", i)
		}
		if _, ok := s.d.Articles[fmt.Sprint("new-a", i)]; !ok {
			t.Errorf("new article %d dropped", i)
		}
	}
	if _, ok := s.d.CVEs["c7"]; !ok {
		t.Error("c7 is among the newest 2000 and must stay")
	}
}
