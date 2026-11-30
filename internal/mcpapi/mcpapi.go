// Package mcpapi serves PatchSight to an AI agent as an MCP server (streamable
// HTTP, docs/MCP.md): read the fix proposals with their order and why they sit
// there, the hosts and the findings, and leave feedback on a proposal. Nothing
// here executes anything or changes a ranking, a proposal or an assessment.
//
// SECURITY: this handler verifies NO token and holds no secret. It must only
// be served behind the separate MCP listener, behind an oauth2-proxy instance
// that validates the bearer token and sets X-Forwarded-User/-Email/-Groups.
// The identity is read by the Identify function the web package provides (the
// same header and group mapping as the web UI); every read is scoped by the
// caller's tenants like the UI pages.
package mcpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"patchsight/internal/inventory"
	"patchsight/internal/playbook"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// Path is the only path the MCP listener serves.
const Path = "/mcp"

// Bounds.
const (
	// MaxBodyBytes bounds one JSON-RPC request (a feedback call is a few hundred bytes).
	MaxBodyBytes = 32 << 10
	// CallTimeout bounds one tool call.
	CallTimeout = 20 * time.Second
	// DefaultLimit and MaxLimit bound every list.
	DefaultLimit = 25
	MaxLimit     = 100
	// MaxOffset bounds offset paging (list_vulns reads offset+limit rows); the cursor has no bound.
	MaxOffset = 900
	// FeedbackPerHour is the per-actor limit of submit_feedback calls.
	FeedbackPerHour = 30
	// MaxInFlight bounds the tool calls served at the same time; more get 429.
	MaxInFlight = 4
)

// Caller is the authenticated identity of one request.
type Caller struct {
	Name  string
	Scope store.Scope
}

// Identify turns a request into a Caller, or returns the HTTP status to
// refuse it with (401 no usable identity, 403 no group grants access). It does
// no verification of its own: it reads what oauth2-proxy set.
type Identify func(r *http.Request) (Caller, int)

// Store is the part of the store the MCP tools may use. Every method takes a
// store.Scope, so no unscoped read is reachable from this package.
type Store interface {
	ListOpenProposalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Proposal, error)
	ListNonOpenProposalsPageScoped(ctx context.Context, sc store.Scope, limit, offset int) ([]store.Proposal, int, error)
	GetProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.Proposal, []store.ProposalEvent, bool, error)
	HostTenantScoped(ctx context.Context, sc store.Scope, host string) (string, bool, error)
	ListHostsScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error)
	ListHostNamesScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error)
	InstalledPackagesScoped(ctx context.Context, sc store.Scope, names ...string) ([]store.HostPackage, error)
	ListFindingsScoped(ctx context.Context, sc store.Scope, host, severity string, limit int) ([]store.Finding, int, error)
	ListFindingsAfterScoped(ctx context.Context, sc store.Scope, host, severity string, after *store.FindingCursor, limit int) ([]store.Finding, int, error)
	FixCandidatesScoped(ctx context.Context, sc store.Scope, q store.FixCandidatesQuery) (store.FixCandidates, error)
	FixHostBatches(ctx context.Context, sc store.Scope, q store.FixCandidatesQuery, yield func(store.FixCandidates) error) error
	FixContainerBatches(ctx context.Context, sc store.Scope, q store.FixCandidatesQuery, yield func(store.FixCandidates) error) error
	FixCandidatesCompact(ctx context.Context, sc store.Scope, q store.FixCandidatesQuery) (store.FixCandidates, error)
	ListAssessedScoped(ctx context.Context, sc store.Scope, host string) ([]store.Finding, error)
	SuggestionsScoped(ctx context.Context, sc store.Scope, host string) (map[string]*store.Suggestion, error)
	HostPackagesScoped(ctx context.Context, sc store.Scope, host string) ([]inventory.Package, error)
	HostAptScoped(ctx context.Context, sc store.Scope, host string) (*store.HostApt, error)
	InactiveKernelsScoped(ctx context.Context, sc store.Scope, host string) (map[[2]string]bool, error)
	HostContainerScoped(ctx context.Context, sc store.Scope, host string) (string, error)
	ListCombinedScoped(ctx context.Context, sc store.Scope, f store.CombinedFilter, limit int) (store.CombinedList, error)
	HostStatusScoped(ctx context.Context, sc store.Scope) ([]store.HostStatus, error)
	NotCoveredAppsScoped(ctx context.Context, sc store.Scope) ([]store.AppInstance, error)
	// HostLangPackages is not scoped: callers pass only hosts taken from a scoped list.
	HostLangPackages(ctx context.Context, host string) ([]inventory.LangPackage, bool, error)
	AddFeedbackScoped(ctx context.Context, sc store.Scope, actor string, proposalID int64, verdict, reason string) (store.Feedback, error)
	ListFeedbackScoped(ctx context.Context, sc store.Scope, proposalID int64, limit, offset int) ([]store.Feedback, int, error)
}

// PlaybookAdvisor is *playbook.Checker.
type PlaybookAdvisor interface {
	Advise(fixes ...string) playbook.Advice
}

// Options configures the handler.
type Options struct {
	Store    Store
	Identify Identify
	Log      *slog.Logger
	// Playbook answers the playbook check of a proposal's fix (nil = "unchecked").
	Playbook PlaybookAdvisor
	// AllowedOrigins are the browser origins that may call the endpoint. MCP
	// clients send no Origin header; a request that carries one from any other
	// origin is refused (the MCP spec's DNS rebinding rule).
	AllowedOrigins []string
	// AISuggest says the local AI hints exist ([llm] enabled): get_proposal then
	// reports their count.
	AISuggest bool
	// Rank supplies KEV, EPSS and exposure data to the proposal ranking (nil = none).
	Rank proprank.Source
	// Now is the clock (nil = time.Now); tests set it.
	Now func() time.Time
}

type server struct {
	o       Options
	origins []string
	lim     *limiter
	now     func() time.Time
	slots   chan struct{}
	fix     fixCache
}

type ctxKey struct{}

// Handler returns the HTTP handler of the MCP listener: only POST /mcp, with
// the origin check, the identity check, a body bound and per-request tool
// servers bound to the caller. Sessions are stateless: no session id exists
// that a second identity could reuse.
func Handler(o Options) (http.Handler, error) {
	if o.Store == nil || o.Identify == nil || o.Log == nil {
		return nil, errors.New("mcpapi: missing option")
	}
	s := &server{o: o, now: o.Now}
	if s.now == nil {
		s.now = time.Now
	}
	s.slots = make(chan struct{}, MaxInFlight)
	s.lim = newLimiter(FeedbackPerHour, time.Hour, s.now)
	for _, org := range o.AllowedOrigins {
		u, err := url.Parse(org)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" {
			return nil, errors.New("mcpapi: invalid allowed origin (want scheme://host[:port])")
		}
		s.origins = append(s.origins, strings.ToLower(u.Scheme+"://"+u.Host))
	}
	sdk := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		c, ok := r.Context().Value(ctxKey{}).(Caller)
		if !ok {
			return nil
		}
		return s.newServer(c)
	}, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: MaxBodyBytes,
	})
	mux := http.NewServeMux()
	mux.HandleFunc(Path, func(w http.ResponseWriter, r *http.Request) {
		if !s.originOK(r) {
			s.o.Log.Warn("mcp: origin refused", "origin", r.Header.Get("Origin"))
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		c, status := o.Identify(r)
		if status != 0 {
			if status == http.StatusUnauthorized {
				http.Error(w, "authentication required", status)
			} else {
				http.Error(w, "forbidden", status)
			}
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent requests", http.StatusTooManyRequests)
			return
		}
		// A JSON-RPC batch packs many calls into one request past the in-flight cap.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && t[0] == '[' {
			http.Error(w, "JSON-RPC batches are not supported", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		sdk.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
	})
	return mux, nil
}

// originOK: no Origin header (every MCP client that is not a browser) is fine;
// one that is present must be in the allowed list.
func (s *server) originOK(r *http.Request) bool {
	vals := r.Header.Values("Origin")
	if len(vals) == 0 {
		return true
	}
	return len(vals) == 1 && slices.Contains(s.origins, strings.ToLower(vals[0]))
}

// limiter is a sliding-window limit per actor, in memory.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	hits   map[string][]time.Time
}

func newLimiter(max int, window time.Duration, now func() time.Time) *limiter {
	return &limiter{max: max, window: window, now: now, hits: map[string][]time.Time{}}
}

// allow records a hit for actor and reports whether it is within the limit.
func (l *limiter) allow(actor string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)
	for k, ts := range l.hits { // drop idle actors, so the map cannot grow without bound
		if len(ts) == 0 || ts[len(ts)-1].Before(cutoff) {
			delete(l.hits, k)
		}
	}
	ts := l.hits[actor]
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	ts = ts[i:]
	if len(ts) >= l.max {
		l.hits[actor] = ts
		return false
	}
	l.hits[actor] = append(ts, now)
	return true
}
