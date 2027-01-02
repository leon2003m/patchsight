package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/chatbot"
	"patchsight/internal/config"
	"patchsight/internal/llm"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

// runChatbot is `patchsight chatbot -config FILE`: the Matrix bot as its own
// process. It opens the database read-only and reads only the Matrix token,
// the optional LLM key and the optional NVD key. It never starts the web UI,
// the collector, the notifier or any writer, and never loads the secrets of
// those (Semaphore, audit key, Zabbix, webhooks).
func runChatbot(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("chatbot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultConfigPath, "path to the TOML config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	bot, closeFn, err := buildChatbot(ctx, cfg, log)
	if err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	defer closeFn()
	if err := bot.Run(ctx); err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	return 0
}

// buildChatbot wires the bot from the config. The secret files it reads are
// exactly: notify.matrix.token_file, llm.api_key_file (only with [llm] enabled)
// and nvd.api_key_file (only with nvd.url set).
func buildChatbot(ctx context.Context, cfg *config.Config, log *slog.Logger) (*chatbot.Bot, func(), error) {
	noop := func() {}
	if !cfg.Chatbot.Enabled {
		return nil, noop, errors.New("chatbot is not enabled ([chatbot] enabled = true)")
	}
	rooms, ambiguous, skipped := cfg.ChatRooms()
	for _, r := range ambiguous {
		log.Error("room is both global and a tenant room, or belongs to several scopes; the bot stays silent there", "room", r)
	}
	for _, n := range skipped {
		log.Warn("tenant target is on another homeserver or uses another token; the bot does not serve it", "target", n)
	}
	var rs []chatbot.Room
	for _, r := range rooms {
		sc := store.AllScope
		if r.Tenant != "" {
			sc = store.TenantScope(r.Tenant)
		}
		rs = append(rs, chatbot.Room{ID: r.ID, Scope: sc})
	}
	if len(rs) == 0 {
		return nil, noop, errors.New("chatbot: no room left to answer in")
	}
	tok, err := secret.FromFile(cfg.Notify.Matrix.TokenFile)
	if err != nil {
		return nil, noop, fmt.Errorf("notify.matrix.token_file: %w", err)
	}
	st, err := openReadOnlyRetry(ctx, cfg.DBPath, log)
	if err != nil {
		return nil, noop, fmt.Errorf("open database read-only: %w", err)
	}
	state, err := chatbot.OpenState(cfg.Chatbot.StateDir, nil)
	if err != nil {
		_ = st.Close()
		return nil, noop, err
	}
	o := chatbot.Options{Homeserver: cfg.Notify.Matrix.Homeserver, Token: tok, AllowHTTP: cfg.Notify.AllowHTTP,
		Rooms: rs, Senders: cfg.Chatbot.AllowedSenders, Store: st, State: state, PublicURL: cfg.PublicURL, Log: log}

	if cfg.NVD.URL != "" {
		var key secret.Secret
		if cfg.NVD.APIKeyFile != "" {
			if key, err = secret.FromFile(cfg.NVD.APIKeyFile); err != nil {
				_ = st.Close()
				return nil, noop, fmt.Errorf("nvd.api_key_file: %w", err)
			}
		}
		o.NVD = &assetfeed.CVELookup{Cache: state, URL: cfg.NVD.URL, APIKey: key, AllowHTTP: cfg.NVD.AllowHTTP}
	}
	allow, err := chatbot.ParseAllowlist(cfg.Chatbot.ArticleDomains)
	if err != nil {
		_ = st.Close()
		return nil, noop, err
	}
	redir, err := chatbot.ParseDomainList("redirect_domains", cfg.Chatbot.RedirectDomains)
	if err != nil {
		_ = st.Close()
		return nil, noop, err
	}
	o.Fetcher = &chatbot.Fetcher{Domains: allow, Redirectors: redir, AllowHTTP: cfg.Notify.AllowHTTP}
	if cfg.LLM.Enabled {
		cl, err := newLLMClient(cfg.LLM)
		if err != nil {
			_ = st.Close()
			return nil, noop, err
		}
		o.Extractor = llm.NewArticleExtractor(cl)
	}
	log.Info("article reading on", "domains", allow.Len(), "redirectors", redir.Len(), "ai", cfg.LLM.Enabled)
	bot, err := chatbot.New(o)
	if err != nil {
		_ = st.Close()
		return nil, noop, err
	}
	return bot, func() { _ = st.Close() }, nil
}

// The bot can start before the main process has created the database and its
// -wal/-shm files (prod 2026-11-17: one "open database read-only failed" at
// start, then a container restart). Retry for a while instead of exiting.
var (
	roOpenAttempts = 30
	roOpenWait     = 2 * time.Second
	roOpen         = store.OpenReadOnly
)

func openReadOnlyRetry(ctx context.Context, path string, log *slog.Logger) (*store.Store, error) {
	var err error
	for i := 1; i <= roOpenAttempts; i++ {
		var st *store.Store
		if st, err = roOpen(path); err == nil {
			return st, nil
		}
		if i < roOpenAttempts {
			log.Warn("database not ready yet, retrying", "err", err, "attempt", i)
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("waiting for the database: %w (last error: %w)", ctx.Err(), err)
			case <-time.After(roOpenWait):
			}
		}
	}
	return nil, err
}
