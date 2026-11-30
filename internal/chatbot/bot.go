// Package chatbot is the Matrix bot that answers CVE questions. It is a
// separate, read-only process (patchsight chatbot): it opens the database
// read-only, holds only the Matrix token, the optional LLM and NVD keys, and
// can say things in its rooms but change nothing in PatchSight. It reads
// messages of allowlisted senders in its configured, unencrypted rooms, looks
// up CVE ids (and, with a local LLM, the identifiers of allowlisted article
// links) in PatchSight's own data and replies with a notice.
//
// SECURITY: the homeserver authenticates the senders; the bot only compares the
// event's sender with its allowlist. Text the bot reads (messages, articles,
// NVD, advisories) is untrusted: it selects lookups at most, and every word of
// the reply is built from our data, escaped, and never says "safe" or "clean".
package chatbot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/vulncheck"
)

// Limits.
const (
	maxCVEsPerMessage = 5
	maxBodyRunes      = 4000
	maxSyncBytes      = 8 << 20
	maxBackoffWait    = 5 * time.Minute
	defaultSyncWait   = 30 * time.Second
	answerTimeout     = 90 * time.Second
)

var cveRe = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}`)

// Store is what the bot reads: only scoped reads.
type Store interface {
	vulncheck.Store
	ScanDBVersionScoped(ctx context.Context, sc store.Scope) (string, error)
	AppInstancesScoped(ctx context.Context, sc store.Scope) ([]store.AppInstance, error)
	ContainerInventoryScoped(ctx context.Context, sc store.Scope, f store.ContainerFilter) (store.ContainerInventory, error)
}

// NVD looks up the software of a CVE (assetfeed.CVELookup). A nil NVD is off.
type NVD interface {
	Lookup(ctx context.Context, cve string) (assetfeed.CVEInfo, error)
}

// Extractor reads the identifiers of an article (llm.ArticleExtractor). A nil
// Extractor means links are read without AI: only CVE ids found in the text count.
type Extractor interface {
	Extract(ctx context.Context, text string) (*llm.ArticleFacts, error)
}

// Room is a room the bot answers in and the scope of the data it may show there.
type Room struct {
	ID    string
	Scope store.Scope
}

// Options configures a Bot.
type Options struct {
	Homeserver string
	Token      secret.Secret
	AllowHTTP  bool // lab only: http homeserver and public_url
	Rooms      []Room
	Senders    []string
	Store      Store
	State      *State
	NVD        NVD
	Extractor  Extractor
	Fetcher    *Fetcher
	PublicURL  string
	Log        *slog.Logger
	Now        func() time.Time
	// Timeout is the HTTP timeout of one request besides the sync (default 15s).
	Timeout time.Duration
	// SyncWait is the long-poll time (default 30s); Backoff the first retry wait (default 2s).
	SyncWait, Backoff time.Duration
	// RoomGap is the least time between two replies in one room (default 3s),
	// PerMinute the most replies per minute overall (default 20).
	RoomGap   time.Duration
	PerMinute int
}

// Bot answers CVE questions.
type Bot struct {
	o       Options
	base    string
	client  *http.Client
	rooms   map[string]Room
	senders map[string]bool
	self    string
	start   time.Time
	link    notify.LinkPolicy

	roomLast map[string]time.Time
	sent     []time.Time
}

// New validates the options.
func New(o Options) (*Bot, error) {
	u, err := url.Parse(o.Homeserver)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && o.AllowHTTP)) {
		return nil, errors.New("chatbot: homeserver must be an absolute https URL (http only with allow_http)")
	}
	if o.Store == nil || o.State == nil || o.Log == nil {
		return nil, errors.New("chatbot: missing store, state or logger")
	}
	if len(o.Senders) == 0 || len(o.Rooms) == 0 {
		return nil, errors.New("chatbot: allowed senders and rooms are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.SyncWait < 0 {
		o.SyncWait = 0
	} else if o.SyncWait == 0 {
		o.SyncWait = defaultSyncWait
	}
	if o.Backoff <= 0 {
		o.Backoff = 2 * time.Second
	}
	if o.RoomGap <= 0 {
		o.RoomGap = 3 * time.Second
	}
	if o.PerMinute <= 0 {
		o.PerMinute = 20
	}
	b := &Bot{o: o, base: strings.TrimRight(o.Homeserver, "/"), rooms: map[string]Room{}, senders: map[string]bool{},
		roomLast: map[string]time.Time{}, link: notify.LinkPolicy{PublicURL: o.PublicURL, AllowHTTP: o.AllowHTTP}}
	b.client = notify.NewHTTPClient(o.SyncWait + o.Timeout)
	for _, r := range o.Rooms {
		if !notify.ValidRoomID.MatchString(r.ID) {
			return nil, errors.New("chatbot: invalid room id")
		}
		b.rooms[r.ID] = r
	}
	for _, s := range o.Senders {
		b.senders[s] = true
	}
	return b, nil
}

func (b *Bot) header() map[string]string {
	return map[string]string{"Authorization": "Bearer " + b.o.Token.Reveal(), "Content-Type": "application/json"}
}

func (b *Bot) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	return notify.Do(ctx, b.client, time.Second, limit, http.MethodGet, b.base+path, b.header(), nil, b.o.Token.Reveal())
}

// setup learns the bot's own user id and drops the rooms it cannot read.
func (b *Bot) setup(ctx context.Context) error {
	raw, err := b.get(ctx, "/_matrix/client/v3/account/whoami", 64<<10)
	if err != nil {
		return err
	}
	var who struct {
		UserID string `json:"user_id"`
	}
	if json.Unmarshal(raw, &who) != nil || who.UserID == "" {
		return errors.New("whoami: unexpected answer")
	}
	b.self = who.UserID
	for id := range b.rooms {
		_, err := b.get(ctx, "/_matrix/client/v3/rooms/"+url.PathEscape(id)+"/state/m.room.encryption", 64<<10)
		status, _ := notify.ErrStatus(err)
		switch {
		case err == nil:
			b.o.Log.Error("room is end-to-end encrypted; the bot cannot read it, use an unencrypted room", "room", id)
			delete(b.rooms, id)
		case status == http.StatusNotFound:
			// no m.room.encryption state: not encrypted
		case status == http.StatusForbidden:
			b.o.Log.Error("the bot is not in the room or may not read its state; skipping the room", "room", id)
			delete(b.rooms, id)
		default:
			return err // unknown: retry the whole setup, never guess "unencrypted"
		}
	}
	if len(b.rooms) == 0 {
		return errNoRooms
	}
	return nil
}

var errNoRooms = errors.New("no readable room is left")

func (b *Bot) filter() string {
	ids := make([]string, 0, len(b.rooms))
	for id := range b.rooms {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	f := map[string]any{
		"presence":     map[string]any{"types": []string{}},
		"account_data": map[string]any{"types": []string{}},
		"room": map[string]any{
			"rooms":        ids,
			"timeline":     map[string]any{"types": []string{"m.room.message"}, "limit": 50},
			"state":        map[string]any{"types": []string{}},
			"ephemeral":    map[string]any{"types": []string{}},
			"account_data": map[string]any{"types": []string{}},
		},
	}
	j, _ := json.Marshal(f)
	return string(j)
}

type syncEvent struct {
	Type     string  `json:"type"`
	Sender   string  `json:"sender"`
	EventID  string  `json:"event_id"`
	TS       int64   `json:"origin_server_ts"`
	StateKey *string `json:"state_key"`
	Content  struct {
		MsgType   string `json:"msgtype"`
		Body      string `json:"body"`
		RelatesTo struct {
			RelType   string `json:"rel_type"`
			InReplyTo struct {
				EventID string `json:"event_id"`
			} `json:"m.in_reply_to"`
		} `json:"m.relates_to"`
	} `json:"content"`
}

type syncResp struct {
	NextBatch string `json:"next_batch"`
	Rooms     struct {
		Join map[string]struct {
			Timeline struct {
				Events []syncEvent `json:"events"`
			} `json:"timeline"`
		} `json:"join"`
	} `json:"rooms"`
}

func (b *Bot) sync(ctx context.Context, since string, wait time.Duration) (*syncResp, error) {
	q := url.Values{}
	q.Set("filter", b.filter())
	q.Set("timeout", strconv.FormatInt(wait.Milliseconds(), 10))
	if since != "" {
		q.Set("since", since)
	}
	raw, err := b.get(ctx, "/_matrix/client/v3/sync?"+q.Encode(), maxSyncBytes)
	if err != nil {
		return nil, err
	}
	var r syncResp
	if json.Unmarshal(raw, &r) != nil || r.NextBatch == "" {
		return nil, errors.New("sync: unexpected answer")
	}
	return &r, nil
}

// Run syncs until ctx ends. It returns nil on a cancelled context and an error
// only when no room is usable at all.
func (b *Bot) Run(ctx context.Context) error {
	b.start = b.o.Now()
	fails := 0
	wait := func() bool {
		d := b.o.Backoff << min(fails, 20)
		if d > maxBackoffWait || d <= 0 {
			d = maxBackoffWait
		}
		fails++
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	for {
		err := b.setup(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errNoRooms) {
			return err
		}
		b.o.Log.Warn("chatbot setup failed, retrying", "err", err)
		if !wait() {
			return nil
		}
	}
	fails = 0
	token := b.o.State.SyncToken()
	if token == "" {
		// First start: remember the position, answer nothing from history.
		for {
			r, err := b.sync(ctx, "", 0)
			if err == nil {
				token = r.NextBatch
				if err = b.o.State.SetSyncToken(token); err == nil {
					break
				}
			}
			if ctx.Err() != nil {
				return nil
			}
			b.o.Log.Warn("initial sync failed, retrying", "err", err)
			if !wait() {
				return nil
			}
		}
		fails = 0
		b.o.Log.Info("chatbot started: first sync done, nothing answered from history", "rooms", len(b.rooms))
	} else {
		b.o.Log.Info("chatbot started: resuming", "rooms", len(b.rooms))
	}
	for ctx.Err() == nil {
		r, err := b.sync(ctx, token, b.o.SyncWait)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if status, code := notify.ErrStatus(err); status == http.StatusBadRequest && code == "M_UNKNOWN_POS" {
				token = ""
				b.o.Log.Warn("sync position unknown to the homeserver, starting over without answering history")
			} else {
				b.o.Log.Warn("sync failed, backing off", "err", err)
			}
			if token == "" {
				if r, err := b.sync(ctx, "", 0); err == nil {
					token = r.NextBatch
					_ = b.o.State.SetSyncToken(token)
					fails = 0
					continue
				}
			}
			if !wait() {
				return nil
			}
			continue
		}
		fails = 0
		for roomID, jr := range r.Rooms.Join {
			room, ok := b.rooms[roomID]
			if !ok {
				continue
			}
			for _, ev := range jr.Timeline.Events {
				b.handle(ctx, room, ev)
			}
		}
		if r.NextBatch != token {
			token = r.NextBatch
			if err := b.o.State.SetSyncToken(token); err != nil {
				b.o.Log.Error("cannot save the sync position", "err", err)
			}
		}
	}
	return nil
}

// extractCVEs returns the distinct upper-case CVE ids of a text, at most max.
func extractCVEs(s string, max int) []string {
	var out []string
	for _, m := range cveRe.FindAllString(s, -1) {
		m = strings.ToUpper(m)
		if len(m) > 40 || slices.Contains(out, m) {
			continue
		}
		out = append(out, m)
		if len(out) >= max {
			break
		}
	}
	return out
}

// stripReplyFallback removes the quoted lines ("> ...") that a client puts at
// the start of a reply, so a CVE of the quoted message is not asked again.
func stripReplyFallback(body string) string {
	if !strings.HasPrefix(body, "> ") {
		return body
	}
	lines := strings.Split(body, "\n")
	i := 0
	for i < len(lines) && strings.HasPrefix(lines[i], ">") {
		i++
	}
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	return strings.Join(lines[i:], "\n")
}

// handle applies the answer rules to one event. Everything else is ignored
// silently (debug log only).
func (b *Bot) handle(ctx context.Context, room Room, ev syncEvent) {
	skip := func(why string) { b.o.Log.Debug("chatbot ignores an event", "why", why, "room", room.ID) }
	switch {
	case ev.Type != "m.room.message" || ev.StateKey != nil:
		skip("type")
		return
	case ev.Content.MsgType != "m.text":
		skip("msgtype") // also m.notice
		return
	case !b.senders[ev.Sender]:
		skip("sender not allowed")
		return
	case ev.Sender == b.self:
		skip("own message")
		return
	case ev.Content.RelatesTo.RelType == "m.replace":
		skip("edit")
		return
	case ev.EventID == "" || ev.TS < b.start.UnixMilli():
		skip("older than the bot's start")
		return
	}
	body := ev.Content.Body
	if ev.Content.RelatesTo.InReplyTo.EventID != "" {
		body = stripReplyFallback(body)
	}
	if r := []rune(body); len(r) > maxBodyRunes {
		body = string(r[:maxBodyRunes])
	}
	cves := extractCVEs(body, maxCVEsPerMessage)
	urls := ExtractURLs(body, maxArticleURLs) // links are always answered, with or without the LLM
	if len(cves) == 0 && len(urls) == 0 {
		skip("nothing to look up")
		return
	}
	if !b.allowReply(room.ID) {
		b.o.Log.Warn("chatbot rate limit: reply dropped", "room", room.ID)
		return
	}
	actx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	rp := b.compose(actx, room, cves, urls)
	if rp == nil {
		return
	}
	if err := b.send(ctx, room.ID, ev.EventID, rp); err != nil {
		b.o.Log.Warn("chatbot reply failed", "room", room.ID, "err", err)
	}
}

// allowReply applies the limits: one reply per RoomGap per room, PerMinute overall.
func (b *Bot) allowReply(roomID string) bool {
	now := b.o.Now()
	if t, ok := b.roomLast[roomID]; ok && now.Sub(t) < b.o.RoomGap {
		return false
	}
	keep := b.sent[:0]
	for _, t := range b.sent {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	b.sent = keep
	if len(b.sent) >= b.o.PerMinute {
		return false
	}
	b.sent = append(b.sent, now)
	b.roomLast[roomID] = now
	return true
}

type replyEvent struct {
	MsgType       string         `json:"msgtype"`
	Body          string         `json:"body"`
	Format        string         `json:"format"`
	FormattedBody string         `json:"formatted_body"`
	Mentions      map[string]any `json:"m.mentions"`
	RelatesTo     map[string]any `json:"m.relates_to"`
}

func (b *Bot) send(ctx context.Context, roomID, replyTo string, rp *reply) error {
	plain, htmlBody := rp.render()
	ev := replyEvent{MsgType: "m.notice", Body: plain, Format: "org.matrix.custom.html", FormattedBody: htmlBody,
		Mentions: map[string]any{}, RelatesTo: map[string]any{"m.in_reply_to": map[string]any{"event_id": replyTo}}}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errors.New("no random txn id")
	}
	target := b.base + "/_matrix/client/v3/rooms/" + url.PathEscape(roomID) + "/send/m.room.message/pwbot-" + hex.EncodeToString(id[:])
	_, err = notify.Do(ctx, b.client, time.Second, 64<<10, http.MethodPut, target, b.header(), body, b.o.Token.Reveal())
	return err
}
