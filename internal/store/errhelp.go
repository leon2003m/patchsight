package store

import (
	"fmt"
	"hash"
	"io"
	"log/slog"

	"patchsight/internal/logonce"
)

// closeQuiet closes a prepared statement that was only used inside one
// transaction. The transaction's Commit or Rollback decides the outcome and
// reports its own error; a Close error on the statement carries nothing the
// caller could act on.
func closeQuiet(c io.Closer) { _ = c.Close() }

// hashf writes a formatted record to a hash. hash.Hash.Write never returns an
// error (see the hash package documentation), so the result is dropped here
// once instead of at every call site.
func hashf(h hash.Hash, format string, a ...any) { _, _ = fmt.Fprintf(h, format, a...) }

// pkgCount is one (package name, count) row of a grouped query.
type pkgCount struct {
	name string
	n    int
}

// softWarn and softLog report a stored value that cannot be read and that the caller replaces with a safe
// default (see softErr). The key is a fixed site name, so the tracker stays small: the first hit at a site warns,
// later hits log at debug level.
var (
	softWarn logonce.Tracker
	softLog  = slog.Default
)

// softErr logs err for a best-effort fallback. The caller keeps going with its default, but the problem
// (a corrupt stored value, an unreadable disk) shows in the log instead of disappearing.
func softErr(site, msg string, err error, args ...any) {
	softWarn.Warn(softLog(), site, msg, append([]any{"err", err}, args...)...)
}
