package notify

import (
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
)

// SendText (the weekly digest) goes over the same verified TLS session and is not wrapped or capped.
func TestEmailSendText(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	e, err := NewEmail(testEmailCfg(f, ca))
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 3*MaxText)
	if err := e.SendText(context.Background(), "[PatchSight] Weekly digest 2026-11-30 to 2026-12-06", "digest line\n"+long+"\n"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.plainSeen {
		t.Error("MAIL before TLS")
	}
	msg, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || subj != "[PatchSight] Weekly digest 2026-11-30 to 2026-12-06" {
		t.Errorf("subject %q %v", subj, err)
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	got := strings.ReplaceAll(string(b), "\r\n", "\n")
	if got != "digest line\n"+long+"\n" {
		t.Errorf("body changed: %d bytes", len(got))
	}
}
