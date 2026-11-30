package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/secret"
)

// ValidRoomID matches Matrix room IDs: "!opaque:server" (or "!opaque" for
// room version 12).
var ValidRoomID = regexp.MustCompile(`^![A-Za-z0-9._~=+/-]{1,255}(:[A-Za-z0-9.\-\[\]:]{1,255})?$`)

// Matrix sends m.notice events with the client-server API using a bot
// access token (secret).
type Matrix struct {
	base    string
	roomID  string
	token   secret.Secret
	client  *http.Client
	backoff time.Duration
}

// NewMatrix validates homeserver (https, or http with allowHTTP) and room ID.
func NewMatrix(homeserver, roomID string, token secret.Secret, allowHTTP bool, timeout time.Duration) (*Matrix, error) {
	u, err := url.Parse(homeserver)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP)) {
		return nil, errors.New("matrix: homeserver must be an absolute https URL (http only with allow_http)")
	}
	if !ValidRoomID.MatchString(roomID) {
		return nil, errors.New("matrix: invalid room_id")
	}
	return &Matrix{base: strings.TrimRight(homeserver, "/"), roomID: roomID, token: token,
		client: newHTTPClient(timeout), backoff: time.Second}, nil
}

// Name implements Notifier.
func (x *Matrix) Name() string { return "matrix" }

type matrixEvent struct {
	MsgType       string         `json:"msgtype"`
	Body          string         `json:"body"`
	Format        string         `json:"format"`
	FormattedBody string         `json:"formatted_body"`
	Mentions      map[string]any `json:"m.mentions"`
}

// newMatrixEvent builds the event. Untrusted text is HTML-escaped and placed in
// <code>/<pre><code> (no markup). Element X still linkifies inside code
// blocks, so addresses were already defanged by LinkPolicy.prepare. The only element with an attribute
// is the link, which was validated by LinkPolicy.
// "m.mentions": {} suppresses pings; the body text gets broken mentions too
// for clients that still match "@room" in the plain body.
func newMatrixEvent(m Message) matrixEvent {
	subject := "[" + strings.ToUpper(string(m.Severity)) + "] " + breakMentions(m.Title)
	text := breakMentions(m.Text)
	body := subject
	if text != "" {
		body += "\n" + text
	}
	body += "\nOpen in PatchSight (login required): " + m.Link

	h := "<strong><code>" + html.EscapeString(subject) + "</code></strong>"
	if text != "" {
		h += "<pre><code>" + html.EscapeString(text) + "</code></pre>"
	}
	h += `<br><a href="` + html.EscapeString(m.Link) + `">Open in PatchSight</a> (login required)`
	return matrixEvent{MsgType: "m.notice", Body: body, Format: "org.matrix.custom.html",
		FormattedBody: h, Mentions: map[string]any{}}
}

// Notify implements Notifier.
func (x *Matrix) Notify(ctx context.Context, m Message) error {
	body, err := json.Marshal(newMatrixEvent(m))
	if err != nil {
		return err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errors.New("no random txn id")
	}
	// The same txnId is kept for the retry, so a retry can never duplicate.
	target := x.base + "/_matrix/client/v3/rooms/" + url.PathEscape(x.roomID) +
		"/send/m.room.message/pw-" + hex.EncodeToString(id[:])
	_, err = send(ctx, x.client, x.backoff, http.MethodPut, target, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + x.token.Reveal(),
	}, body, x.token.Reveal())
	return err
}
