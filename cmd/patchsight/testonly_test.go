package main

import (
	"context"
	"log/slog"
	"patchsight/internal/config"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// startDiagnostics starts the optional diagnostics snapshot loop (development
// and evaluation installs only, see docs/RUNBOOK.md). With
// diagnostics.log_snapshot = false (the default) nothing is started. It
// reports whether the loop was started.
func startDiagnostics(ctx context.Context, cfg *config.Config, st *store.Store, dbStatus func() vuln.DBStatus, log *slog.Logger) bool {
	return startDiagnosticsWith(ctx, cfg, st, dbStatus, nil, nil, nil, log)
}
