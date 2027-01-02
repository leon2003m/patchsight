// Command pw-scalegen builds a synthetic fleet database for the scale
// benchmark (see docs/SCALE.md). It is a developer tool, not part of the product.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/pprof"
	"time"

	"patchsight/internal/scalegen"
	"patchsight/internal/store"
)

func main() {
	out := flag.String("db", "scale.db", "database file to create (must not exist)")
	scale := flag.String("scale", "60k", "60k | 300k | 1500k, or a number of findings")
	prof := flag.String("cpuprofile", "", "write a CPU profile of the build to this file")
	measure := flag.Bool("measure", false, "after the build, time the write paths the performance gates name")
	hist := flag.String("history", "", "seed patch history of this length, e.g. 24mo (turns history capture on for the build)")
	rounds := flag.Int("proposal-rounds", 8, "rounds of proposal history for every host (approvals, closed proposals, assessments, feedback); 0 = one open proposal per host")
	flag.Parse()
	histMonths := 0
	if *hist != "" {
		if _, err := fmt.Sscanf(*hist, "%dmo", &histMonths); err != nil || histMonths < 1 || histMonths > 36 {
			fmt.Fprintln(os.Stderr, "-history must look like 24mo (1 to 36 months)")
			os.Exit(2)
		}
	}
	if *prof != "" {
		f, err := os.Create(*prof)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// Kept on purpose: the later os.Exit calls are usage or refusal errors before any
		// build work, so a truncated profile loses nothing (gocritic exitAfterDefer).
		defer pprof.StopCPUProfile()
	}
	n, name, err := ParseScale(*scale)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2) //nolint:gocritic // exitAfterDefer kept: see comment at the defer
	}
	if _, err := os.Stat(*out); err == nil {
		fmt.Fprintln(os.Stderr, "refusing to overwrite", *out)
		os.Exit(2)
	}
	st, err := store.Open(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()
	st.ThrowAway() // a generated database: no sync, journal in memory
	if histMonths > 0 {
		st.SetHistory(store.HistoryOptions{Enabled: true})
		// generation phase only: throwaway data, no durability needed; production settings return below
		if err := st.SetBulkLoad(context.Background(), true); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	t := time.Now()
	spec := scalegen.ForFindings(name, n)
	spec.ProposalRounds = max(*rounds, 0)
	m, err := scalegen.Build(context.Background(), st, spec, func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if histMonths > 0 {
		if err := scalegen.SeedHistory(context.Background(), st, m, histMonths, func(f string, a ...any) { fmt.Printf(f+"\n", a...) }); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := st.SetBulkLoad(context.Background(), false); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := scalegen.ReportHistory(context.Background(), st, histMonths, func(f string, a ...any) { fmt.Printf(f+"\n", a...) }); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *measure {
		if err := scalegen.Measure(context.Background(), st, m, func(f string, a ...any) { fmt.Printf(f+"\n", a...) }); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	// Kept on purpose: scalegen.Meta is a dev-tool report whose keys are the Go field names;
	// tags on every field would only repeat them (musttag).
	b, err := json.MarshalIndent(m, "", "  ") //nolint:musttag // see comment above
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out+".meta.json", b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Kept on purpose: the type is store.HostSnapshot (internal/store, out of scope for the
	// tag pass); the keys are the Go field names, which pw-fakezabbix reads back (musttag).
	sb, err := json.Marshal(m.Snapshots) //nolint:musttag // see comment above
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out+".snap.json", sb, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("built %s in %v\n", *out, time.Since(t).Round(time.Second))
}

// ParseScale maps a scale name or a plain number to a finding count.
func ParseScale(s string) (int, string, error) {
	switch s {
	case "60k":
		return 60000, s, nil
	case "300k":
		return 300000, s, nil
	case "1500k", "1.5M":
		return 1500000, "1500k", nil
	}
	var n int
	if _, err := fmt.Sscan(s, &n); err != nil || n < 1000 {
		return 0, "", errors.New("scale must be 60k, 300k, 1500k or a number >= 1000")
	}
	return n, s, nil
}
