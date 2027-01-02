package store

import (
	"context"
	"database/sql"
)

// FeedVEX is the feed name of the VEX repository download (FeedState.Feed). Its state is the table vex_feed.
const FeedVEX = "vex"

// VEXFeedState returns the state of the VEX repository download (ok = false: never tried).
func (s *Store) VEXFeedState(ctx context.Context) (st FeedState, ok bool, err error) {
	st.Feed = FeedVEX
	err = s.q().QueryRowContext(ctx, `SELECT last_try,last_ok,error,fails FROM vex_feed`).Scan(&st.LastTry, &st.LastOK, &st.Error, &st.Fails)
	if err == sql.ErrNoRows {
		return st, false, nil
	}
	return st, err == nil, err
}

// SaveVEXSuccess records a good download.
func (s *Store) SaveVEXSuccess(ctx context.Context) error {
	t := s.ts()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vex_feed(id,last_try,last_ok,error) VALUES (1,?,?,'')
		 ON CONFLICT(id) DO UPDATE SET last_try=excluded.last_try,last_ok=excluded.last_ok,error='',fails=0`, t, t)
	return err
}

// SaveVEXFailure records a failed download. The time of the last success stays.
func (s *Store) SaveVEXFailure(ctx context.Context, msg string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vex_feed(id,last_try,error,fails) VALUES (1,?,?,1)
		 ON CONFLICT(id) DO UPDATE SET last_try=excluded.last_try,error=excluded.error,fails=fails+1`,
		s.ts(), failureText(msg))
	return err
}
