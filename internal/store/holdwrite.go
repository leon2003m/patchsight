package store

import "context"

// HoldWriteForTest runs a write transaction on the store's own connection that
// stays open (and holds the write lock) until release is closed, like a long
// ingest. held is closed once the transaction has written. It exists for the
// web tests that prove page reads do not wait for the writer.
func (s *Store) HoldWriteForTest(ctx context.Context, held chan<- struct{}, release <-chan struct{}) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		close(held)
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name, applied_at) VALUES ('~held~', '')`); err != nil {
		close(held)
		return err
	}
	close(held)
	<-release
	return nil
}
