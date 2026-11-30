package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"patchsight/internal/secret"
)

// TestIntegrationMatrix sends to a REAL homeserver and reads the event back
// through /messages. It is skipped unless PW_ITEST_MATRIX_URL is set;
// lab/scripts/notify-integration.sh starts the lab homeserver, registers the
// bot and room, and runs it. Env: PW_ITEST_MATRIX_URL, PW_ITEST_MATRIX_ROOM,
// PW_ITEST_MATRIX_TOKEN_FILE.
func TestIntegrationMatrix(t *testing.T) {
	hs := os.Getenv("PW_ITEST_MATRIX_URL")
	if hs == "" {
		t.Skip("PW_ITEST_MATRIX_URL not set (see lab/scripts/notify-integration.sh)")
	}
	room, tokFile := os.Getenv("PW_ITEST_MATRIX_ROOM"), os.Getenv("PW_ITEST_MATRIX_TOKEN_FILE")
	tok, err := secret.FromFile(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	mx, err := NewMatrix(hs, room, tok, true, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := Fanout{Targets: []Notifier{mx}, Link: LinkPolicy{PublicURL: "http://pw.lab:8080", AllowHTTP: true}}
	marker := "itest-" + time.Now().Format("150405.000000")
	msg := Message{
		Title:    marker + " <b>bold</b> @room",
		Text:     "CVE-2026-0001 \"quoted\" & <script>alert(1)</script> @all [x](https://evil.example) #general\nsecond line",
		Link:     "http://pw.lab:8080/proposals/42?a=1&b=2",
		Severity: SevCritical,
	}
	if err := f.Send(context.Background(), msg); err != nil {
		t.Fatalf("send: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(hs, "/")+"/_matrix/client/v3/rooms/"+url.PathEscape(room)+"/messages?dir=b&limit=20", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("messages request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		t.Fatalf("messages: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Chunk []struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		} `json:"chunk"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	for _, ev := range out.Chunk {
		if ev.Type != "m.room.message" || !strings.Contains(string(ev.Content), marker) {
			continue
		}
		var c map[string]json.RawMessage
		if err := json.Unmarshal(ev.Content, &c); err != nil {
			t.Fatal(err)
		}
		var body, formatted, format, msgtype string
		_ = json.Unmarshal(c["body"], &body)
		_ = json.Unmarshal(c["formatted_body"], &formatted)
		_ = json.Unmarshal(c["format"], &format)
		_ = json.Unmarshal(c["msgtype"], &msgtype)
		t.Logf("body: %q", body)
		t.Logf("formatted_body: %q", formatted)
		if msgtype != "m.notice" || format != "org.matrix.custom.html" {
			t.Errorf("msgtype=%q format=%q", msgtype, format)
		}
		if m := strings.TrimSpace(string(c["m.mentions"])); m != "{}" {
			t.Errorf("m.mentions = %q, want {}", m)
		}
		if strings.Contains(body, "@room") || strings.Contains(body, "@all") || strings.Contains(formatted, "@room") || strings.Contains(formatted, "@all") {
			t.Error("raw mention survived")
		}
		for _, bad := range []string{"<script", "<b>bold", `<a href="https://evil`, "://evil", "evil.example"} {
			if strings.Contains(formatted, bad) {
				t.Errorf("formatted_body contains %q", bad)
			}
		}
		for _, want := range []string{"&lt;b&gt;bold&lt;/b&gt;", "&lt;script&gt;", "&#34;quoted&#34; &amp;", "\nsecond line", "<pre><code>",
			`<a href="http://pw.lab:8080/proposals/42?a=1&amp;b=2">`} {
			if !strings.Contains(formatted, want) {
				t.Errorf("formatted_body lacks %q", want)
			}
		}
		if strings.Count(formatted, "<a ") != 1 {
			t.Errorf("expected exactly one link: %q", formatted)
		}
		if !strings.Contains(body, "http://pw.lab:8080/proposals/42?a=1&b=2") || !strings.Contains(body, "<script>") {
			t.Errorf("plain body should carry the raw text and link: %q", body)
		}
		return
	}
	t.Fatalf("event with marker %s not found in /messages", marker)
}

// TestIntegrationRocketChat sends through a REAL Rocket.Chat incoming webhook
// and reads the stored message back through the REST API (groups.history).
// It is skipped unless PW_ITEST_ROCKETCHAT_URL is set;
// lab/scripts/notify-rocketchat.sh starts the lab server, creates the bot, the
// private channel and the webhook, and runs it. Env: PW_ITEST_ROCKETCHAT_URL,
// _CHANNEL (private group name), _WEBHOOK_FILE, _TOKEN_FILE, _USERID_FILE
// (admin API credentials, used only to read the message back).
func TestIntegrationRocketChat(t *testing.T) {
	base := os.Getenv("PW_ITEST_ROCKETCHAT_URL")
	if base == "" {
		t.Skip("PW_ITEST_ROCKETCHAT_URL not set (see lab/scripts/notify-rocketchat.sh)")
	}
	channel := os.Getenv("PW_ITEST_ROCKETCHAT_CHANNEL")
	hook, err := secret.FromFile(os.Getenv("PW_ITEST_ROCKETCHAT_WEBHOOK_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := secret.FromFile(os.Getenv("PW_ITEST_ROCKETCHAT_TOKEN_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	uid, err := secret.FromFile(os.Getenv("PW_ITEST_ROCKETCHAT_USERID_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := NewRocketChat(hook, true, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := Fanout{Targets: []Notifier{rc}, Link: LinkPolicy{PublicURL: "http://pw.lab:8080", AllowHTTP: true}}
	marker := "itest-" + time.Now().Format("150405.000000")
	msg := Message{
		Title:    marker + " <b>bold</b> @room `tick`",
		Text:     "CVE-2026-0001 \"quoted\" & <script>alert(1)</script> @all @here [x](https://evil.example) #general ``` fence\nsecond line",
		Link:     "http://pw.lab:8080/proposals/42?a=1&b=2",
		Severity: SevCritical,
	}
	if err := f.Send(context.Background(), msg); err != nil {
		t.Fatalf("send: %v", err)
	}

	type rcMsg struct {
		Msg      string            `json:"msg"`
		Mentions []json.RawMessage `json:"mentions"`
		Channels []json.RawMessage `json:"channels"`
		U        struct {
			Username string `json:"username"`
		} `json:"u"`
	}
	find := func() (*rcMsg, error) {
		req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/groups.history?roomName="+url.QueryEscape(channel)+"&count=50", nil)
		req.Header.Set("X-Auth-Token", tok.Reveal())
		req.Header.Set("X-User-Id", uid.Reveal())
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if resp.StatusCode != 200 {
			return nil, errors.New("groups.history: HTTP " + resp.Status)
		}
		var out struct {
			Messages []rcMsg `json:"messages"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		for i := range out.Messages {
			if strings.Contains(out.Messages[i].Msg, marker) {
				return &out.Messages[i], nil
			}
		}
		return nil, nil
	}
	var got *rcMsg
	for i := 0; i < 20 && got == nil; i++ {
		if got, err = find(); err != nil {
			t.Fatal(err)
		}
		if got == nil {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if got == nil {
		t.Fatalf("message with marker %s not found in the channel", marker)
	}
	t.Logf("msg: %q", got.Msg)
	t.Logf("posted by %q, server-side mentions=%d channels=%d", got.U.Username, len(got.Mentions), len(got.Channels))

	if got.U.Username != "pwbot" {
		t.Errorf("posted by %q, want the webhook's bot user pwbot", got.U.Username)
	}
	if len(got.Mentions) != 0 || len(got.Channels) != 0 {
		t.Errorf("server parsed mentions=%s channels=%s, want none", got.Mentions, got.Channels)
	}
	for _, bad := range []string{"@room", "@all", "@here", "#general", "://evil", "evil.example"} {
		if strings.Contains(got.Msg, bad) {
			t.Errorf("message contains %q", bad)
		}
	}
	// exactly one code span (2 backticks, the title's own backticks became ') and one fence (6)
	if n := strings.Count(got.Msg, "`"); n != 8 {
		t.Errorf("backticks=%d, want 8: %q", n, got.Msg)
	}
	for _, want := range []string{"*[CRITICAL]* `" + marker, "```\nCVE-2026-0001", "\nsecond line\n```\n",
		"&", "<script>"} {
		if !strings.Contains(got.Msg, want) {
			t.Errorf("message lacks %q", want)
		}
	}
	if !strings.HasSuffix(got.Msg, "\nOpen in PatchSight (login required): http://pw.lab:8080/proposals/42?a=1&b=2") {
		t.Errorf("link line missing or altered: %q", got.Msg)
	}
	if strings.Count(got.Msg, "http://") != 1 {
		t.Errorf("expected exactly one URL (ours): %q", got.Msg)
	}
}
