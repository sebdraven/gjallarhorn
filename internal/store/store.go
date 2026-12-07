package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sebdraven/gjallarhorn/internal/match"
)

//go:embed migrations/*.sql
var migrations embed.FS

const maxErrorLen = 1000

type Store struct {
	pool *pgxpool.Pool
}

func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connecting to database: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	// A dedicated database/sql handle, so closing it leaves the pool alone.
	db := stdlib.OpenDB(*s.pool.Config().ConnConfig)
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
	if err != nil {
		return fmt.Errorf("preparing migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("applying migrations: %w", err)
	}
	return nil
}

// NextIndex reports false when the log has never been checkpointed.
func (s *Store) NextIndex(ctx context.Context, logID string) (int64, bool, error) {
	var next *int64
	err := s.pool.QueryRow(ctx, `SELECT next_index FROM logs WHERE log_id = $1`, logID).Scan(&next)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && next == nil) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return *next, true, nil
}

// Commit writes the sightings and then the log progress in one transaction,
// so next_index never moves past a match that is not stored. It follows a
// successful read, so it clears the error state.
func (s *Store) Commit(ctx context.Context, p Progress, sightings []Sighting) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, si := range sightings {
			c := si.Cert
			names := c.DNSNames
			if names == nil {
				names = []string{}
			}
			b.Queue(`INSERT INTO certs (sha256, serial, issuer, not_before, not_after, dns_names, is_precert)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (sha256) DO NOTHING`,
				c.SHA256, c.Serial, c.Issuer, c.NotBefore, c.NotAfter, names, c.IsPrecert)
			b.Queue(`INSERT INTO sightings (sha256, log_id, leaf_index, log_timestamp)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT (sha256, log_id) DO NOTHING`,
				c.SHA256, si.LogID, si.LeafIndex, si.LogTimestamp)
			for _, h := range si.Hits {
				b.Queue(`INSERT INTO hits (fqdn, sha256) VALUES ($1, $2)
					ON CONFLICT (fqdn, sha256) DO NOTHING`, h, c.SHA256)
			}
		}
		b.Queue(`INSERT INTO logs (log_id, url, next_index, last_checkpoint_size, last_success_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (log_id) DO UPDATE SET
				url = EXCLUDED.url,
				next_index = EXCLUDED.next_index,
				last_checkpoint_size = EXCLUDED.last_checkpoint_size,
				last_success_at = EXCLUDED.last_success_at,
				last_error = NULL,
				last_error_at = NULL,
				consecutive_failures = 0`,
			p.LogID, p.URL, p.NextIndex, p.CheckpointSize)
		return tx.SendBatch(ctx, b).Close()
	})
}

// RecordCheckpoint stores the latest checkpoint size without touching next_index.
func (s *Store) RecordCheckpoint(ctx context.Context, logID, url string, size int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO logs (log_id, url, last_checkpoint_size, last_checkpoint_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (log_id) DO UPDATE SET
			url = EXCLUDED.url,
			last_checkpoint_size = EXCLUDED.last_checkpoint_size,
			last_checkpoint_at = EXCLUDED.last_checkpoint_at`,
		logID, url, size)
	return err
}

func (s *Store) RecordError(ctx context.Context, logID, url string, cause error) error {
	msg := cause.Error()
	if len(msg) > maxErrorLen {
		msg = msg[:maxErrorLen]
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO logs (log_id, url, last_error, last_error_at, consecutive_failures)
		VALUES ($1, $2, $3, now(), 1)
		ON CONFLICT (log_id) DO UPDATE SET
			url = EXCLUDED.url,
			last_error = EXCLUDED.last_error,
			last_error_at = EXCLUDED.last_error_at,
			consecutive_failures = logs.consecutive_failures + 1`,
		logID, url, msg)
	return err
}

func (s *Store) ListWatch(ctx context.Context) ([]WatchEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT fqdn, source, added_at FROM watch ORDER BY fqdn`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[WatchEntry])
}

// ReplaceWatch makes the watchlist exactly fqdns. Existing entries keep their
// source and added_at.
func (s *Store) ReplaceWatch(ctx context.Context, fqdns []string, source string) (added, removed int, err error) {
	if fqdns == nil {
		fqdns = []string{}
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM watch WHERE NOT (fqdn = ANY($1::text[]))`, fqdns)
		if err != nil {
			return err
		}
		removed = int(tag.RowsAffected())
		tag, err = tx.Exec(ctx, `INSERT INTO watch (fqdn, source)
			SELECT f, $2 FROM unnest($1::text[]) AS f
			ON CONFLICT (fqdn) DO NOTHING`, fqdns, source)
		if err != nil {
			return err
		}
		added = int(tag.RowsAffected())
		return nil
	})
	return added, removed, err
}

func (s *Store) AddWatch(ctx context.Context, fqdn, source string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO watch (fqdn, source) VALUES ($1, $2)
		ON CONFLICT (fqdn) DO NOTHING`, fqdn, source)
	return tag.RowsAffected() == 1, err
}

func (s *Store) RemoveWatch(ctx context.Context, fqdn string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM watch WHERE fqdn = $1`, fqdn)
	return tag.RowsAffected() == 1, err
}

// FindWatch returns the most specific watched entry among candidates, or nil.
func (s *Store) FindWatch(ctx context.Context, candidates []string) (*WatchEntry, error) {
	var e WatchEntry
	err := s.pool.QueryRow(ctx, `SELECT fqdn, source, added_at FROM watch
		WHERE fqdn = ANY($1::text[])
		ORDER BY length(fqdn) DESC LIMIT 1`, candidates).Scan(&e.FQDN, &e.Source, &e.AddedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.AddedAt = e.AddedAt.UTC()
	return &e, nil
}

// Candidates come from hits on the domain, its watched parents and, with
// IncludeSubdomains, its watched children; dns_names then decides the match.
// Domain is validated upstream to [a-z0-9.-], so it is safe inside LIKE.
const queryCertsSQL = `
SELECT c.sha256, c.serial, c.issuer, c.not_before, c.not_after, c.dns_names, c.is_precert, c.first_seen_at
FROM certs c
WHERE c.sha256 IN (
    SELECT h.sha256 FROM hits h
    WHERE h.fqdn = ANY($1::text[])
       OR ($3::boolean AND h.fqdn LIKE '%.' || $2::text)
)
AND EXISTS (
    SELECT 1 FROM unnest(c.dns_names) AS n(name)
    WHERE regexp_replace(n.name, '^\*\.', '') = $2::text
       OR ($3::boolean AND n.name LIKE '%.' || $2::text)
)
AND ($4::timestamptz IS NULL OR c.first_seen_at >= $4::timestamptz)
ORDER BY c.not_before DESC, c.sha256
LIMIT $5::integer`

func (s *Store) QueryCerts(ctx context.Context, q CertQuery) ([]CertRecord, error) {
	rows, err := s.pool.Query(ctx, queryCertsSQL,
		match.Ancestors(q.Domain), q.Domain, q.IncludeSubdomains, q.Since, q.Limit)
	if err != nil {
		return nil, err
	}
	certs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (CertRecord, error) {
		var c CertRecord
		err := row.Scan(&c.SHA256, &c.Serial, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.DNSNames, &c.IsPrecert, &c.FirstSeenAt)
		c.NotBefore, c.NotAfter, c.FirstSeenAt = c.NotBefore.UTC(), c.NotAfter.UTC(), c.FirstSeenAt.UTC()
		c.Logs = []LogSighting{}
		return c, err
	})
	if err != nil || len(certs) == 0 {
		return certs, err
	}

	pos := make(map[string]int, len(certs))
	hashes := make([]string, len(certs))
	for i, c := range certs {
		pos[c.SHA256] = i
		hashes[i] = c.SHA256
	}
	rows, err = s.pool.Query(ctx, `SELECT sha256, log_id, leaf_index, log_timestamp FROM sightings
		WHERE sha256 = ANY($1::text[]) ORDER BY log_timestamp, log_id`, hashes)
	if err != nil {
		return nil, err
	}
	var (
		hash string
		ls   LogSighting
	)
	_, err = pgx.ForEachRow(rows, []any{&hash, &ls.LogID, &ls.LeafIndex, &ls.LogTimestamp}, func() error {
		ls.LogTimestamp = ls.LogTimestamp.UTC()
		i := pos[hash]
		certs[i].Logs = append(certs[i].Logs, ls)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return certs, nil
}

func (s *Store) Status(ctx context.Context) (*Status, error) {
	st := &Status{}
	err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM watch), (SELECT count(*) FROM certs)`).
		Scan(&st.WatchlistSize, &st.CertsStored)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT log_id, url, next_index, last_checkpoint_size, last_checkpoint_at,
		last_success_at, last_error, last_error_at, consecutive_failures FROM logs ORDER BY url, log_id`)
	if err != nil {
		return nil, err
	}
	st.Logs, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (LogStatus, error) {
		var l LogStatus
		err := row.Scan(&l.LogID, &l.URL, &l.NextIndex, &l.LastCheckpointSize, &l.LastCheckpointAt,
			&l.LastSuccessAt, &l.LastError, &l.LastErrorAt, &l.ConsecutiveFailures)
		if l.NextIndex != nil {
			lag := max(l.LastCheckpointSize-*l.NextIndex, 0)
			l.Lag = &lag
		}
		l.LastCheckpointAt = utc(l.LastCheckpointAt)
		l.LastSuccessAt, l.LastErrorAt = utc(l.LastSuccessAt), utc(l.LastErrorAt)
		return l, err
	})
	if err != nil {
		return nil, err
	}
	if st.Logs == nil {
		st.Logs = []LogStatus{}
	}
	return st, nil
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
