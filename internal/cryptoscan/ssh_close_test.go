package cryptoscan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A successful SSH probe logs no warning about closing a connection that it closed itself. Not parallel: it takes the
// default logger.
func TestSSHProbeNoCloseWarning(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	port := serveSSH(t, signer)
	sc, st := newScanner(t, []string{fmt.Sprintf("sshbox=127.0.0.1:%d/ssh", port)}, nil)
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	hasObs(t, st, "sshbox", "pubkey", "ed25519")
	if strings.Contains(log.String(), "close connection") {
		t.Errorf("close warning on a good probe:\n%s", log.String())
	}
}
