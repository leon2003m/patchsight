package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"syscall"

	"patchsight/internal/store"
)

// runDiag implements `patchsight diag cve-agg -db FILE [-scope SC] CVE-ID...`: it
// decodes the packed cells of the cve_agg rows of a CVE (the per-host counts per
// class) that plain SQL cannot read. Read-only: the database is opened with
// mode=ro.
func runDiag(args []string, w io.Writer) int {
	const usage = "usage: patchsight diag cve-agg -db FILE [-scope SC] CVE-ID..."
	if len(args) == 0 || args[0] != "cve-agg" {
		fmt.Fprintln(w, usage)
		return 2
	}
	fs := flag.NewFlagSet("diag cve-agg", flag.ContinueOnError)
	fs.SetOutput(w)
	db := fs.String("db", "", "database file (opened read-only)")
	scope := fs.String("scope", "", "only this scope ('*' or a tenant id); default every scope")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *db == "" || fs.NArg() == 0 {
		fmt.Fprintln(w, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st, err := store.OpenReadOnly(*db)
	if err != nil {
		fmt.Fprintln(w, "open:", err)
		return 1
	}
	defer func() { _ = st.Close() }()
	return diagCVEAgg(ctx, st, fs.Args(), *scope, w)
}

func diagCVEAgg(ctx context.Context, st *store.Store, ids []string, scope string, w io.Writer) int {
	code := 0
	for _, id := range ids {
		rows, err := st.DecodeCVEAgg(ctx, id, scope)
		if err != nil {
			fmt.Fprintln(w, id+":", err)
			code = 1
			continue
		}
		if len(rows) == 0 {
			fmt.Fprintf(w, "%s: no cve_agg row\n", id)
			continue
		}
		for _, r := range rows {
			fmt.Fprintf(w, "%s scope=%s findings=%d hosts=%d cells=%d\n", r.Vuln, r.Scope, r.N, r.Hosts, len(r.Cells))
			for _, c := range r.Cells {
				fmt.Fprintf(w, "  %s tier=%s severity=%s fix=%s remote=%v vector=%s impact=%s hosts=%d\n", c.Location, c.Tier, c.Severity, c.Fix, c.Remote, c.Vector, c.Impact, len(c.Hosts))
				for _, h := range c.Hosts {
					fmt.Fprintf(w, "    %s %d\n", h.Host, h.N)
				}
			}
		}
	}
	return code
}
