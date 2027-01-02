package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"patchsight/internal/secret"
)

// RocketChat posts to an incoming webhook. The webhook URL contains the
// token, so it is a secret. Payload: {"text": "..."} as documented by
// Rocket.Chat; no channel/username overrides are ever sent.
type RocketChat struct {
	webhook secret.Secret
	client  *http.Client
	backoff time.Duration
}

// NewRocketChat validates the webhook URL (https, or http with allowHTTP).
func NewRocketChat(webhook secret.Secret, allowHTTP bool, timeout time.Duration) (*RocketChat, error) {
	u, err := url.Parse(webhook.Reveal())
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP)) {
		return nil, errors.New("rocketchat: webhook must be an absolute https URL (http only with allow_http)")
	}
	return &RocketChat{webhook: webhook, client: newHTTPClient(timeout), backoff: time.Second}, nil
}

// Name implements Notifier.
func (r *RocketChat) Name() string { return "rocketchat" }

// rcText makes untrusted text inert in Rocket.Chat markdown: backticks are
// removed (they could end our code span/fence), and mentions are broken.
// The result is only ever placed inside a code span or fence, where markdown,
// autolinks and emoji are not interpreted.
func rcText(s string) string {
	return breakMentions(strings.ReplaceAll(s, "`", "'"))
}

func rcPayload(m Message) ([]byte, error) {
	var b strings.Builder
	b.WriteString("*[" + strings.ToUpper(string(m.Severity)) + "]* `" + rcText(m.Title) + "`")
	if m.Text != "" {
		b.WriteString("\n```\n" + rcText(m.Text) + "\n```")
	}
	b.WriteString("\nOpen in PatchSight (login required): " + m.Link)
	return json.Marshal(map[string]string{"text": b.String()})
}

// Notify implements Notifier.
func (r *RocketChat) Notify(ctx context.Context, m Message) error {
	body, err := rcPayload(m)
	if err != nil {
		return err
	}
	_, err = send(ctx, r.client, r.backoff, http.MethodPost, r.webhook.Reveal(),
		map[string]string{"Content-Type": "application/json"}, body, r.webhook.Reveal())
	return err
}
