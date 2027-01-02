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
func startMCP(ctx context.Context, cfg *config.Config, st, readPool *store.Store, srv *web.Server, pb *playbook.Checker, rank proprank.Source, rankBG *proprank.Refresher, log *slog.Logger) (*http.Server, net.Listener, error) {
	if !cfg.MCP.Enabled {
		return nil, nil, nil
	}
	var meta *mcpapi.ResourceMetadata
	if rm := cfg.MCP.ResourceMetadata; rm.Enabled() {
		meta = &mcpapi.ResourceMetadata{Resource: rm.Resource, AuthorizationServers: rm.AuthorizationServers, ScopesSupported: rm.ScopesSupported}
	}
	h, err := mcpapi.Handler(mcpapi.Options{
		Store: mcpStore{Store: readPool, w: st}, Identify: srv.MCPIdentify, Log: log, Playbook: pb,
		AllowedOrigins: cfg.MCP.AllowedOrigins, AISuggest: cfg.LLM.Enabled, Rank: rank, RankBackground: rankBG,
		ResourceMetadata: meta,
	})
	if err != nil {
		return nil, nil, err
	}
	ln, err := web.ListenContext(ctx, cfg.MCP.Listen, cfg.MCP.AllowNonLoopback)
	if err != nil {
		return nil, nil, err
	}
	log.Info("mcp api listening", "addr", cfg.MCP.Listen)
	return web.HTTPServer(h), ln, nil
}

// mcpStore reads through the query_only pool, so MCP calls never queue on the
// single write connection, and sends the feedback write and the two writes of
// the stored proposal ranking to the writer. In the server the background
// proprank.Refresher does the ranking and the tools only read; without a
// background ranking (tests) a proposal list runs proprank.Ensure itself, and
// without the forwarded writes list_proposals failed with "internal error"
// whenever a rank was dirty.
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
