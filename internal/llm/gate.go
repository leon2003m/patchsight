package llm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // quiet_hours time zones also work in containers without system tzdata
)

// ErrDeferred is returned by Client.Chat, without any network call, when the
// request budget is used up or background work meets quiet hours. It means
// "try later", not "failed": callers must not cache it as a failure.
var ErrDeferred = errors.New("llm: request deferred (budget or quiet hours)")

// Defaults and bounds of the request budget.
const (
	DefaultMaxRequestsPerHour = 30
	MaxRequestsPerHour        = 3600
)

type ctxKey struct{}

// Background marks ctx as unattended work (the default for unmarked calls).
func Background(ctx context.Context) context.Context { return context.WithValue(ctx, ctxKey{}, false) }

// Interactive marks ctx as work a human asked for: allowed in quiet hours,
// but it still counts against the hourly budget.
func Interactive(ctx context.Context) context.Context { return context.WithValue(ctx, ctxKey{}, true) }

func isInteractive(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKey{}).(bool)
	return v
}

// ParseQuietHours parses "HH:MM-HH:MM" (may wrap midnight) into minutes of the
// day. The empty string means no quiet hours.
func ParseQuietHours(s string) (start, end int, ok bool, err error) {
	if s == "" {
		return 0, 0, false, nil
	}
	bad := errors.New("quiet_hours must look like HH:MM-HH:MM")
	a, b, found := strings.Cut(s, "-")
	if !found {
		return 0, 0, false, bad
	}
	p := func(v string) (int, error) {
		t, err := time.Parse("15:04", v)
		if err != nil || len(v) != 5 {
			return 0, bad
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if start, err = p(a); err != nil {
		return 0, 0, false, err
	}
	if end, err = p(b); err != nil {
		return 0, 0, false, err
	}
	if start == end {
		return 0, 0, false, errors.New("quiet_hours start and end must differ")
	}
	return start, end, true, nil
}

// GateConfig configures a Gate.
type GateConfig struct {
	MaxPerHour int    // 0 = DefaultMaxRequestsPerHour
	QuietHours string // "HH:MM-HH:MM" or ""
	TimeZone   string // IANA name; "" = UTC
}

// Gate is the process-wide request budget (hard sliding one-hour window) and
// quiet-hours check. It is safe for concurrent use.
type Gate struct {
	mu        sync.Mutex
	max       int
	qStart    int
	qEnd      int
	hasQuiet  bool
	loc       *time.Location
	now       func() time.Time
	log       *slog.Logger
	stamps    []time.Time // requests allowed within the last hour, oldest first
	wasQuiet  bool
	wasCapped bool
}

// NewGate validates cfg. now and log may be nil.
func NewGate(cfg GateConfig, now func() time.Time, log *slog.Logger) (*Gate, error) {
	g := &Gate{max: cfg.MaxPerHour, now: now, log: log, loc: time.UTC}
	if g.max == 0 {
		g.max = DefaultMaxRequestsPerHour
	}
	if g.max < 1 || g.max > MaxRequestsPerHour {
		return nil, fmt.Errorf("max_requests_per_hour must be between 1 and %d", MaxRequestsPerHour)
	}
	var err error
	if g.qStart, g.qEnd, g.hasQuiet, err = ParseQuietHours(cfg.QuietHours); err != nil {
		return nil, err
	}
	if cfg.TimeZone != "" {
		if g.loc, err = time.LoadLocation(cfg.TimeZone); err != nil {
			return nil, fmt.Errorf("time_zone %q is not a known IANA zone", cfg.TimeZone)
		}
	}
	if g.now == nil {
		g.now = time.Now
	}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	return g, nil
}

func (g *Gate) quiet(t time.Time) bool {
	if !g.hasQuiet {
		return false
	}
	t = t.In(g.loc)
	m := t.Hour()*60 + t.Minute()
	if g.qStart < g.qEnd {
		return m >= g.qStart && m < g.qEnd
	}
	return m >= g.qStart || m < g.qEnd // wraps midnight
}

// Allow reserves one request. It returns ErrDeferred when the request must not
// be sent. Unmarked contexts count as background.
func (g *Gate) Allow(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	q := g.quiet(now)
	if q != g.wasQuiet {
		g.wasQuiet = q
		if q {
			g.log.Info("llm quiet hours start, background work paused")
		} else {
			g.log.Info("llm quiet hours end, background work resumes")
		}
	}
	if q && !isInteractive(ctx) {
		return ErrDeferred
	}
	cut := now.Add(-time.Hour)
	i := 0
	for i < len(g.stamps) && !g.stamps[i].After(cut) {
		i++
	}
	g.stamps = g.stamps[i:]
	if len(g.stamps) >= g.max {
		if !g.wasCapped {
			g.wasCapped = true
			g.log.Info("llm budget reached, deferring background work", "max_per_hour", g.max)
		}
		return ErrDeferred
	}
	g.wasCapped = false
	g.stamps = append(g.stamps, now)
	return nil
}
