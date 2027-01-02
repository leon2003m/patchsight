package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

func chatConfig(t *testing.T, extra string) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "pw.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tok := filepath.Join(dir, "matrix.token")
	if err := os.WriteFile(tok, []byte("syt_token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Secrets the bot must never open: unreadable files (opening one would fail) and missing ones.
	locked := filepath.Join(dir, "locked-secret")
	if err := os.WriteFile(locked, []byte("never-read"), 0o000); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing-secret")
	conf := fmt.Sprintf(`kill_switch_path = %q
db_path = %q
public_url = "https://pw.example"
audit_key_file = %q
[zabbix]
url = "https://zbx.example"
token_file = %q
[semaphore]
enabled = true
url = "https://sem.example"
status_token_file = %q
project_id = 1
[images]
username = "u"
password_file = %q
[notify]
enabled = true
[notify.rocketchat]
webhook_file = %q
[notify.matrix]
homeserver = "https://m.example"
room_id = "!g:m.example"
token_file = %q
[llm]
enabled = false
api_key_file = %q
[chatbot]
enabled = true
allowed_senders = ["@owner:m.example"]
state_dir = %q
`, filepath.Join(dir, "kill"), db, locked, missing, locked, missing, locked, tok, missing, filepath.Join(dir, "state"))
	p := filepath.Join(dir, "c.toml")
	if err := os.WriteFile(p, []byte(conf+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, dir
}

// The chatbot start path reads the Matrix token and nothing else: every other
// secret file of the config is unreadable or missing, and the bot still starts.
func TestChatbotNeverOpensOtherSecrets(t *testing.T) {
	cfg, _ := chatConfig(t, "")
	bot, closeFn, err := buildChatbot(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("the bot needed another secret: %v", err)
	}
	defer closeFn()
	if bot == nil {
		t.Fatal("no bot")
	}
}

// With [llm] enabled the LLM key is read (and only then); with nvd.url the NVD key is.
func TestChatbotReadsOnlyItsOptionalKeys(t *testing.T) {
	cfg, _ := chatConfig(t, "")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.LLM.Enabled, cfg.LLM.URL, cfg.LLM.Model = true, "http://127.0.0.1:1", "m"
	cfg.LLM.Timeout.Duration = 1e9
	if _, _, err := buildChatbot(context.Background(), cfg, log); err == nil {
		t.Fatal("the LLM key file is missing but the bot started")
	}
	cfg.LLM.Enabled = false
	cfg.NVD.URL, cfg.NVD.APIKeyFile = "https://nvd.example/rest/json/cves/2.0", "/nonexistent/nvd.key"
	if _, _, err := buildChatbot(context.Background(), cfg, log); err == nil {
		t.Fatal("the NVD key file is missing but the bot started")
	}
}

func TestChatbotNeedsEnabledAndDatabase(t *testing.T) {
	cfg, _ := chatConfig(t, "")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.Chatbot.Enabled = false
	if _, _, err := buildChatbot(context.Background(), cfg, log); err == nil {
		t.Error("started while disabled")
	}
	cfg.Chatbot.Enabled = true
	cfg.DBPath = filepath.Join(t.TempDir(), "does-not-exist.db")
	// All attempts still run; only the wait between them is short (the real one is 2 s).
	ow := roOpenWait
	t.Cleanup(func() { roOpenWait = ow })
	roOpenWait = time.Millisecond
	if _, _, err := buildChatbot(context.Background(), cfg, log); err == nil {
		t.Error("started without a database")
	}
	if _, err := os.Stat(cfg.DBPath); err == nil {
		t.Error("the bot created a database")
	}
}
