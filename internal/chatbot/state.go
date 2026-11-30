package chatbot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"patchsight/internal/assetfeed"
)

const (
	stateFile     = "chatbot-state.json"
	maxStateCVEs  = 2000
	maxStateArts  = 200
	maxStateBytes = 16 << 20
)

type cveEntry struct {
	FetchedAt time.Time `json:"fetched_at"`
	FailedAt  time.Time `json:"failed_at"`
	Known     bool      `json:"known"`
	Products  string    `json:"products"`
}

// ArticleEntry is a cached article extraction (validated identifiers only).
type ArticleEntry struct {
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

type stateData struct {
	SyncToken string                  `json:"sync_token"`
	CVEs      map[string]cveEntry     `json:"nvd"`
	Articles  map[string]ArticleEntry `json:"articles"`
}

// State is the bot's own writable state: the Matrix sync position and the NVD
// and article caches. It lives in a file below the bot's state directory,
// never in the PatchSight database (which the bot opens read-only).
type State struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
	d    stateData
}

// OpenState reads (or starts) the state file in dir, which is created 0700.
// An unreadable file is started over: the state is only a cache and a position.
func OpenState(dir string, now func() time.Time) (*State, error) {
	if dir == "" {
		return nil, errors.New("chatbot: state_dir is not set")
	}
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("chatbot: cannot create state_dir")
	}
	s := &State{path: filepath.Join(dir, stateFile), now: now}
	s.d = stateData{CVEs: map[string]cveEntry{}, Articles: map[string]ArticleEntry{}}
	if b, err := os.ReadFile(s.path); err == nil && len(b) <= maxStateBytes {
		var d stateData
		if json.Unmarshal(b, &d) == nil {
			if d.CVEs == nil {
				d.CVEs = map[string]cveEntry{}
			}
			if d.Articles == nil {
				d.Articles = map[string]ArticleEntry{}
			}
			s.d = d
		}
	}
	// Prove that the directory is writable now, not at the first answer.
	if err := s.save(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *State) save() error {
	s.prune()
	b, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.New("chatbot: cannot write the state file")
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return errors.New("chatbot: cannot write the state file")
	}
	return nil
}

func (s *State) prune() {
	if len(s.d.CVEs) > maxStateCVEs {
		type kv struct {
			k string
			t time.Time
		}
		var all []kv
		for k, v := range s.d.CVEs {
			all = append(all, kv{k, v.FetchedAt})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, e := range all[:len(all)-maxStateCVEs] {
			delete(s.d.CVEs, e.k)
		}
	}
	if len(s.d.Articles) > maxStateArts {
		type kv struct {
			k string
			t time.Time
		}
		var all []kv
		for k, v := range s.d.Articles {
			all = append(all, kv{k, v.At})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, e := range all[:len(all)-maxStateArts] {
			delete(s.d.Articles, e.k)
		}
	}
}

// SyncToken returns the saved Matrix next_batch ("" = never synced).
func (s *State) SyncToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.SyncToken
}

// SetSyncToken saves the position.
func (s *State) SetSyncToken(t string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.SyncToken = t
	return s.save()
}

// GetCVECache implements assetfeed.CVECache.
func (s *State) GetCVECache(_ context.Context, cve string) (assetfeed.CVECacheEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.d.CVEs[cve]
	if !ok {
		return assetfeed.CVECacheEntry{}, nil
	}
	return assetfeed.CVECacheEntry{Found: true, FetchedAt: e.FetchedAt, FailedAt: e.FailedAt, Known: e.Known, Products: e.Products}, nil
}

// PutCVECache implements assetfeed.CVECache.
func (s *State) PutCVECache(_ context.Context, cve string, known bool, products string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.CVEs[cve] = cveEntry{FetchedAt: s.now().UTC(), Known: known, Products: products}
	return s.save()
}

// FailCVECache implements assetfeed.CVECache.
func (s *State) FailCVECache(_ context.Context, cve string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.d.CVEs[cve]
	e.FailedAt = s.now().UTC()
	s.d.CVEs[cve] = e
	return s.save()
}

// Article returns the cached extraction of a URL key, if younger than ttl.
func (s *State) Article(key string, ttl time.Duration) (json.RawMessage, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.d.Articles[key]
	if !ok || s.now().Sub(e.At) > ttl {
		return nil, false
	}
	return e.Data, true
}

// PutArticle caches an extraction.
func (s *State) PutArticle(key string, data json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.Articles[key] = ArticleEntry{At: s.now().UTC(), Data: data}
	return s.save()
}
