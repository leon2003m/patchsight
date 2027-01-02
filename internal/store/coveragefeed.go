package store

import (
	"context"
	"database/sql"
)

// FeedCoverageGit is the feed_state name of the update coverage read from the
// Git repository ([update_coverage] git_inventories).
const FeedCoverageGit = "coverage-git"

// SaveCoverageGit records the result of one refresh of the Git source: errText
// "" is a good read, anything else a failure (the time of the last success stays).
func (s *Store) SaveCoverageGit(ctx context.Context, errText string) error {
	if errText != "" {
		return s.SaveAssetFeedFailure(ctx, FeedCoverageGit, errText)
	}
	t := s.ts()
	_, err := s.db.ExecContext(ctx, `INSERT INTO feed_state(name,last_try,last_ok,ok,error) VALUES(?1,?2,?2,1,'')
ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try, last_ok=excluded.last_ok, ok=1, error=''`, FeedCoverageGit, t)
	return err
}

// CoverageGitState returns the state of the Git source (ok = false: never tried).
func (s *Store) CoverageGitState(ctx context.Context) (st FeedState, ok bool, err error) {
	st.Feed = FeedCoverageGit
	err = s.q().QueryRowContext(ctx, `SELECT last_try,last_ok,error FROM feed_state WHERE name=?1`, FeedCoverageGit).
		Scan(&st.LastTry, &st.LastOK, &st.Error)
	if err == sql.ErrNoRows {
		return st, false, nil
	}
	return st, err == nil, err
}
