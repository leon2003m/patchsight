package digest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"patchsight/internal/notify"
	"patchsight/internal/secret"
)

// chatFake is a fake with the saved state of the chat channel.
type chatFake struct {
	fake
	chatWeek    int64
	chatSaveErr error
	chatSetAct  []int
}

func (f *chatFake) DigestChannelWeek(context.Context, string) (int64, error) { return f.chatWeek, nil }

func (f *chatFake) SetDigestChannelWeek(_ context.Context, _ string, w int64, act int) error {
	if f.chatSaveErr != nil {
		return f.chatSaveErr
	}
	f.chatWeek = w
	f.chatSetAct = append(f.chatSetAct, act)
	return nil
}

type chatSink struct {
	msgs []notify.Message
	err  error
}

func (c *chatSink) Send(_ context.Context, m notify.Message) error {
	if c.err != nil {
		return c.err
	}
	c.msgs = append(c.msgs, m)
	return nil
}

// chatJob builds a job. mail may be nil: the digest then goes to chat only.
func chatJob(src Source, mail *sink, chat ChatSender, clock *time.Time) *Job {
	j := newJob(src, nil, clock)
	if mail != nil {
		j.Send = mail
	}
	j.Chat = chat
	return j
}

func TestChatOnly(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, chat := &chatFake{}, &chatSink{}
	j := chatJob(src, nil, chat, &clock)
	if !j.Tick(context.Background()) || len(chat.msgs) != 1 {
		t.Fatal("not sent to chat")
	}
	for i := 0; i < 3; i++ {
		clock = clock.Add(time.Hour)
		if j.Tick(context.Background()) {
			t.Fatal("sent twice in one week")
		}
	}
	m := chat.msgs[0]
	if !strings.Contains(m.Title, "weekly digest 2026-11-30 to 2026-12-06") || m.Link != "https://ps.example/vulns" ||
		!strings.Contains(m.Text, "Act now: 7 CVEs") {
		t.Errorf("message %+v", m)
	}
	if len(src.chatSetAct) != 1 || src.chatSetAct[0] != 7 {
		t.Errorf("act-now total not saved by the chat channel: %v", src.chatSetAct)
	}
	// a restart keeps the week; the next week sends again
	j2 := chatJob(src, nil, chat, &clock)
	if j2.Tick(context.Background()) {
		t.Fatal("a restart sent the week again")
	}
	clock = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	if !j2.Tick(context.Background()) || len(chat.msgs) != 2 {
		t.Fatal("next week was not sent")
	}
}

func TestChatNoCatchUpFlood(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, chat := &chatFake{chatWeek: Week(clock.AddDate(0, 0, -35))}, &chatSink{}
	j := chatJob(src, nil, chat, &clock)
	for i := 0; i < 5; i++ {
		j.Tick(context.Background())
	}
	if len(chat.msgs) != 1 {
		t.Fatalf("sent %d digests after downtime, want 1", len(chat.msgs))
	}
}

func TestMailAndChat(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, mail, chat := &chatFake{}, &sink{}, &chatSink{}
	j := chatJob(src, mail, chat, &clock)
	if !j.Tick(context.Background()) || len(mail.subjects) != 1 || len(chat.msgs) != 1 {
		t.Fatalf("mail %d chat %d, want 1 and 1", len(mail.subjects), len(chat.msgs))
	}
	if len(src.chatSetAct) != 1 || src.chatSetAct[0] != -1 {
		t.Errorf("the chat channel saved the act-now total with a mail channel on: %v", src.chatSetAct)
	}
	clock = clock.Add(time.Hour)
	if j.Tick(context.Background()) || len(mail.subjects) != 1 || len(chat.msgs) != 1 {
		t.Fatal("sent twice")
	}
}

func TestOneChannelFailsOtherNotResent(t *testing.T) {
	for _, failing := range []string{"chat", "mail"} {
		clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
		src, mail, chat := &chatFake{}, &sink{}, &chatSink{}
		if failing == "chat" {
			chat.err = errors.New("matrix down")
		} else {
			mail.err = errors.New("smtp down")
		}
		j := chatJob(src, mail, chat, &clock)
		if !j.Tick(context.Background()) {
			t.Fatalf("%s fails: the other channel was not sent", failing)
		}
		// Retries: the working channel must not be sent again.
		for i := 0; i < 2; i++ { // one failed try before, two now: inside the first waits
			clock = clock.Add(10 * time.Minute)
			j.Tick(context.Background())
		}
		if failing == "chat" && len(mail.subjects) != 1 || failing == "mail" && len(chat.msgs) != 1 {
			t.Fatalf("%s fails: the working channel was sent again (mail %d, chat %d)", failing, len(mail.subjects), len(chat.msgs))
		}
		// The failing channel comes back: it is sent once, the other is not repeated.
		chat.err, mail.err = nil, nil
		clock = clock.Add(10 * time.Minute)
		j.Tick(context.Background())
		j.Tick(context.Background())
		if len(mail.subjects) != 1 || len(chat.msgs) != 1 {
			t.Fatalf("%s fails: after the repair mail %d chat %d, want 1 and 1", failing, len(mail.subjects), len(chat.msgs))
		}
	}
}

func TestChatFailureBacksOff(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, chat := &chatFake{}, &chatSink{err: errors.New("down")}
	j := chatJob(src, nil, chat, &clock)
	for i := 0; i < 20; i++ { // ticks at one moment: one try, then the wait
		j.Tick(context.Background())
	}
	if src.builds != 1 || src.chatWeek != 0 {
		t.Errorf("builds %d, chat week %d", src.builds, src.chatWeek)
	}
}

func TestChatStateSaveFailureDoesNotResend(t *testing.T) {
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, chat := &chatFake{chatSaveErr: errors.New("db")}, &chatSink{}
	j := chatJob(src, nil, chat, &clock)
	for i := 0; i < 5; i++ {
		j.Tick(context.Background())
	}
	if len(chat.msgs) != 1 {
		t.Fatalf("sent %d times", len(chat.msgs))
	}
}

// The real Matrix notifier: the event is short and has the link.
func TestChatToMatrixEvent(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		_, _ = w.Write([]byte(`{"event_id":"$x"}`))
	}))
	defer srv.Close()
	mx, err := notify.NewMatrix(srv.URL, "!r:hs.example", secret.New("TOKEN"), true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	chat := notify.Fanout{Targets: []notify.Notifier{mx}, Link: notify.LinkPolicy{PublicURL: "https://ps.example"}}
	j := chatJob(&chatFake{}, nil, chat, &clock)
	if !j.Tick(context.Background()) {
		t.Fatal("not sent")
	}
	for _, want := range []string{"weekly digest", "Act now: 7 CVEs", "https://ps.example/vulns", "org.matrix.custom.html"} {
		if !strings.Contains(got, want) {
			t.Errorf("event lacks %q: %s", want, got)
		}
	}
	if strings.Contains(got, "TOKEN") {
		t.Error("token in the event")
	}
}
