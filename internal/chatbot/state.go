package chatbot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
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
// A dir that is not owned by the process user, or that the group or others
// can write, is refused: another local user could then replace the state file.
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
	if err := checkStateDir(dir); err != nil {
		return nil, err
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

// checkStateDir refuses a state directory that is not a directory, not owned
// by the process user, or writable by the group or others.
func checkStateDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return errors.New("chatbot: state_dir is not a directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return errors.New("chatbot: state_dir must be owned by the user of the bot")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("chatbot: state_dir must not be writable by the group or others (use mode 0700)")
	}
	return nil
}

// save writes the state to a new temporary file and renames it over the state
// file. The temporary file is created exclusively and never through a symlink.
func (s *State) save() error {
	s.prune()
	b, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	fail := errors.New("chatbot: cannot write the state file")
	tmp := s.path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- the state_dir from the admin config, checked by checkStateDir; O_NOFOLLOW
	if err != nil {
		return fail
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return fail
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fail
	}
	return nil
}

func (s *State) prune() {
	evictOldest(s.d.CVEs, maxStateCVEs, func(e cveEntry) time.Time { return e.FetchedAt })
	evictOldest(s.d.Articles, maxStateArts, func(e ArticleEntry) time.Time { return e.At })
}

// evictOldest deletes the entries of m with the oldest timestamps until at most limit are left.
func evictOldest[V any](m map[string]V, limit int, at func(V) time.Time) {
	if len(m) <= limit {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k, at(v)})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, e := range all[:len(all)-limit] {
		delete(m, e.k)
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
