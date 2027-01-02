package collector

import (
	"context"
	"time"

	"patchsight/internal/inventory"
)

// maxGitAge is how old a list of git checkouts may be. An older list is ignored (the stored list stays, the
// release check then compares what the host last reported).
const maxGitAge = 7 * 24 * time.Hour

// ingestGit stores the git checkouts of the hosts in names. A host without a usable list (no item, item
// unsupported or unreadable, value too old or dated in the future, unreadable lines) keeps the last stored list;
// nothing is announced from a list that cannot be read. An error here is logged; it never fails the refresh.
func (c *Collector) ingestGit(ctx context.Context, names []string, res map[string]cryptoItem) {
	now := c.clock()
	if err := c.Store.PruneGitCheckouts(ctx); err != nil {
		c.Log.Error("git checkouts: prune", "err", err)
	}
	for _, name := range names {
		it := res[name]
		if !it.present {
			continue // a host without the item is no error: it has no git checkout item
		}
		if reason := c.itemGapReason("git checkouts", KeyGit, "template item and helper script (pw-git-checkouts.sh)", name, it); reason != "" {
			c.Log.Info("git checkouts: no current list", "host", name, "reason", reason)
			continue
		}
		if age := now.Sub(it.clock); age > maxGitAge || age < -time.Hour {
			c.Log.Info("git checkouts: list too old or dated in the future", "host", name, "clock", it.clock)
			continue
		}
		r, err := inventory.ParseGitCheckouts(it.val)
		if err != nil {
			c.itemParseReason("git checkouts", name, it.val, err, inventory.ErrBadHeader)
			continue
		}
		if r.Rejected > 0 {
			c.Log.Warn("git checkouts: unreadable lines skipped", "host", name, "rejected_lines", r.Rejected)
		}
		record := c.Store.RecordGitCheckouts
		if r.Truncated {
			c.Log.Warn("git checkouts: the agent cut the list, checkouts that it does not name are kept", "host", name, "listed", len(r.Items))
			record = c.Store.RecordCutGitCheckouts
		}
		if err := record(ctx, name, r.Items, it.clock); err != nil {
			c.Log.Error("git checkouts: store list", "host", name, "err", err)
		}
	}
	// a host that no longer reports a current list keeps its rows, but nothing rests on them any more
	if err := c.Store.ExpireGitCheckouts(ctx, now.Add(-maxGitAge)); err != nil {
		c.Log.Error("git checkouts: expire", "err", err)
	}
}
