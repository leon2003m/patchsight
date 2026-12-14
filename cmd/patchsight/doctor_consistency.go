package main

import (
	"fmt"
	"time"

	"patchsight/internal/store"
)

// A stored run older than maxCheckRunAge means the weekly check did not finish for more than a week
// (8 days = a week and one day of retries). A "running" entry is a live run for runningGrace.
const (
	maxCheckRunAge = 8 * 24 * time.Hour
	runningGrace   = 2 * time.Hour
)

// consistencyCheck reports the last run of the aggregates consistency check (a weekly copy of the
// database). A skipped run is never shown as "passed".
func consistencyCheck(f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "consistency check state unknown, the database was not read", Next: "Fix the database check first."}
	}
	r := f.AggregatesRun
	if r.At.IsZero() {
		return docCheck{Status: docOK, Fact: "aggregates check: no run stored yet; it runs in the next 03:xx UTC hour"}
	}
	a := age(now.Sub(r.At))
	if d := now.Sub(r.At); d > maxCheckRunAge {
		return docCheck{Status: docWarn, Fact: fmt.Sprintf("aggregates check: no finished run for %d days (last stored run: %s)", int(d.Hours()/24), r.Outcome),
			Next: "Read the PatchSight log (messages about the consistency check). The check runs once a week in the 03:xx UTC hour."}
	}
	switch r.Outcome {
	case store.CheckOutcomeRunning:
		if now.Sub(r.At) < runningGrace {
			return docCheck{Status: docOK, Fact: "aggregates check is running (started " + a + " ago)"}
		}
		return docCheck{Status: docWarn, Fact: "aggregates check: the last run did not finish (crash or OOM?), started " + a + " ago",
			Next: "Read the PatchSight log and check the memory of the service. Run `patchsight -verify` to check at once."}
	case store.CheckOutcomeNoSpace:
		return docCheck{Status: docWarn, Fact: "aggregates check skipped " + a + " ago: not enough free disk space for the database copy",
			Next: "Free disk space in the database directory (at least the size of the database). PatchSight tries again every day in the 03:xx UTC hour."}
	case store.CheckOutcomeViolations:
		return docCheck{Status: docWarn, Fact: "aggregates check found differences " + a + " ago",
			Next: "Run `patchsight -verify` and read the PatchSight log (message CONSISTENCY CHECK FAILED)."}
	case store.CheckOutcomeError:
		return docCheck{Status: docWarn, Fact: "aggregates check could not run " + a + " ago",
			Next: "Read the PatchSight log (message consistency check could not run)."}
	}
	return docCheck{Status: docOK, Fact: "aggregates check passed " + a + " ago"}
}
