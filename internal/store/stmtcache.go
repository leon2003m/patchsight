package store

import (
	"context"
	"database/sql"
	"sync"
)

// The driver compiles the text of a query that is not prepared on every call. For a large statement over the
// rows of one host (hostSoftCTE) compiling costs several times what running it costs, so such statements are
// prepared once for each database handle and kept.

// stmtCache holds the kept statements of one database handle; the copies of a Store share it. Only constant
// texts may be kept (values are bound as parameters): a statement is never dropped and holds memory on every
// connection that ran it.
type stmtCache struct {
	mu sync.Mutex
	m  map[string]*sql.Stmt
}

func (c *stmtCache) get(query string) *sql.Stmt {
	if c == nil { // a handle that keeps no statements
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[query]
}

// keepStmts prepares the texts that are not kept yet. Call it outside a transaction: preparing takes a
// connection of the pool, and the writer has only one. Inside a transaction it does nothing.
func (s *Store) keepStmts(ctx context.Context, queries ...string) error {
	c := s.stmts
	if c == nil || s.txq != nil {
		return nil
	}
	for _, query := range queries {
		c.mu.Lock()
		skip := c.m[query] != nil
		c.mu.Unlock()
		if skip {
			continue
		}
		// not under the lock: a transaction that holds the connection may wait for the lock in get
		st, err := s.db.PrepareContext(ctx, query)
		if err != nil {
			return err
		}
		c.mu.Lock()
		if c.m[query] == nil {
			if c.m == nil {
				c.m = map[string]*sql.Stmt{}
			}
			c.m[query] = st
			st = nil
		}
		c.mu.Unlock()
		if st != nil { // another caller kept the same text
			_ = st.Close()
		}
	}
	return nil
}

// keptQuerier runs a kept text with its prepared statement and every other text as it is.
type keptQuerier struct {
	querier
	stmts *stmtCache
}

// kept is q() that uses the statements of keepStmts.
func (s *Store) kept() querier { return keptQuerier{s.q(), s.stmts} }

// stmt is the kept statement of query for the handle of q, or nil.
func (q keptQuerier) stmt(ctx context.Context, query string) *sql.Stmt {
	st := q.stmts.get(query)
	if st == nil {
		return nil
	}
	switch h := q.querier.(type) {
	case *sql.Tx:
		return h.StmtContext(ctx, st) // closed by the end of the transaction
	case *sql.DB:
		return st
	}
	return nil
}

func (q keptQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if st := q.stmt(ctx, query); st != nil {
		return st.QueryContext(ctx, args...)
	}
	return q.querier.QueryContext(ctx, query, args...)
}

func (q keptQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if st := q.stmt(ctx, query); st != nil {
		return st.QueryRowContext(ctx, args...)
	}
	return q.querier.QueryRowContext(ctx, query, args...)
}
