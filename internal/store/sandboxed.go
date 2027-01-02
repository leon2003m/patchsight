package store

import (
	"context"
	"database/sql"
)

// StateOff is the coverage state of a source whose feature is switched off: the host is judged without it
// (nothing is hidden, the source is simply not part of coverage).
const StateOff = "off"

// saveSandboxedTx records the state and the applications of a host snapshot (inventory.ParseSandboxed).
// SandboxedOn false leaves the default (off, no rows). On with no list is unknown, never "none found".
func saveSandboxedTx(ctx context.Context, tx *sql.Tx, h HostSnapshot) error {
	if !h.SandboxedOn {
		return nil
	}
	state := StateUnknown
	if h.Sandboxed != nil {
		state = StateOK
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET sandboxed_state=? WHERE name=?`, state, h.Name); err != nil {
		return err
	}
	if h.Sandboxed == nil {
		return nil
	}
	for _, a := range h.Sandboxed.Apps {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sandboxed_apps(host,kind,name,version,origin,path) VALUES (?,?,?,?,?,?)`,
			h.Name, a.Kind, a.Name, a.Version, a.Origin, a.Path); err != nil {
			return err
		}
	}
	if n := h.Sandboxed.Unreadable; n > 0 {
		// Directories the agent could not read: one row that counts as not covered (not unknown, not clean).
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sandboxed_apps(host,kind,name,version,origin,path) VALUES (?,?,?,?,?,?)`,
			h.Name, "unreadable", unreadableName(n), "", "", ""); err != nil {
			return err
		}
	}
	return nil
}

// unreadableName is the text of the row that stands for directories the agent could not read.
func unreadableName(n int) string {
	if n == 1 {
		return "1 directory not readable: AppImage files there are not checked"
	}
	return itoa(n) + " directories not readable: AppImage files there are not checked"
}
