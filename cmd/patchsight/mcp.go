package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/mcpapi"
	"patchsight/internal/playbook"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
	"patchsight/internal/web"
)

// startMCP builds the MCP listener and server (docs/MCP.md). With [mcp] disabled
// (the default) it returns nil, nil: no listener, no socket, no handler exists.
// Like the status listener it is separate from the web listener and has no
// token check inside: a bearer-only oauth2-proxy in front of it validates the
// token and sets the identity headers that web.MCPIdentify reads.
func startMCP(cfg *config.Config, st, readPool *store.Store, srv *web.Server, pb *playbook.Checker, rank proprank.Source, log *slog.Logger) (*http.Server, net.Listener, error) {
	if !cfg.MCP.Enabled {
		return nil, nil, nil
	}
	h, err := mcpapi.Handler(mcpapi.Options{
		Store: mcpStore{Store: readPool, w: st}, Identify: srv.MCPIdentify, Log: log, Playbook: pb,
		AllowedOrigins: cfg.MCP.AllowedOrigins, AISuggest: cfg.LLM.Enabled, Rank: rank,
	})
	if err != nil {
		return nil, nil, err
	}
	ln, err := web.Listen(cfg.MCP.Listen, cfg.MCP.AllowNonLoopback)
	if err != nil {
		return nil, nil, err
	}
	log.Info("mcp api listening", "addr", cfg.MCP.Listen)
	return web.HTTPServer(h), ln, nil
}

// mcpStore reads through the query_only pool, so MCP calls never queue on the
// single write connection, and sends the feedback write and the two writes of
// the stored proposal ranking (proprank.Ensure, which every proposal list runs
// and which refills the ranks that a scan dropped) to the writer. Without that,
// list_proposals failed with "internal error" whenever a rank was dirty.
type mcpStore struct {
	*store.Store
	w *store.Store
}

func (m mcpStore) AddFeedbackScoped(ctx context.Context, sc store.Scope, actor string, proposalID int64, verdict, reason string) (store.Feedback, error) {
	return m.w.AddFeedbackScoped(ctx, sc, actor, proposalID, verdict, reason)
}

func (m mcpStore) SaveProposalRanks(ctx context.Context, rs []store.ProposalRank, revs []int64) error {
	return m.w.SaveProposalRanks(ctx, rs, revs)
}

func (m mcpStore) FinishRanking(ctx context.Context, fp string, at time.Time) error {
	return m.w.FinishRanking(ctx, fp, at)
}
