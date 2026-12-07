package tail

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"math/rand/v2"
	"time"

	"filippo.io/sunlight"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/sebdraven/gjallarhorn/internal/cert"
	"github.com/sebdraven/gjallarhorn/internal/loglist"
	"github.com/sebdraven/gjallarhorn/internal/match"
	"github.com/sebdraven/gjallarhorn/internal/store"
)

// EntrySource is the subset of *sunlight.Client used by StaticCT.
type EntrySource interface {
	Checkpoint(ctx context.Context) (tlog.Tree, error)
	// Entries may stop before tree.N; Err reports why it stopped early, if not by choice.
	Entries(ctx context.Context, tree tlog.Tree, start int64) iter.Seq2[int64, *sunlight.LogEntry]
	Err() error
}

type Options struct {
	FlushEvery    int           // commit after this many entries
	FlushInterval time.Duration // or after this much time, whichever comes first
	PollInterval  time.Duration // wait between checkpoints once caught up
	MinBackoff    time.Duration
	MaxBackoff    time.Duration
	CommitTimeout time.Duration
}

func DefaultOptions() Options {
	return Options{
		FlushEvery:    4096,
		FlushInterval: 5 * time.Second,
		PollInterval:  10 * time.Second,
		MinBackoff:    5 * time.Second,
		MaxBackoff:    10 * time.Minute,
		CommitTimeout: 30 * time.Second,
	}
}

// StaticCT tails a c2sp.org/static-ct-api log.
type StaticCT struct {
	log    loglist.Log
	src    EntrySource
	store  Store
	watch  *match.Live
	logger *slog.Logger
	opts   Options

	loaded      bool
	known       bool
	next        int64
	parseErrors int64
}

func NewStaticCT(l loglist.Log, src EntrySource, st Store, watch *match.Live, logger *slog.Logger, opts Options) *StaticCT {
	return &StaticCT{log: l, src: src, store: st, watch: watch, logger: logger, opts: opts}
}

func (t *StaticCT) Run(ctx context.Context) {
	backoff := t.opts.MinBackoff
	for {
		err := t.cycle(ctx)
		if ctx.Err() != nil {
			return
		}
		wait := t.opts.PollInterval
		if err != nil {
			wait = backoff + rand.N(backoff/2+1)
			backoff = min(backoff*2, t.opts.MaxBackoff)
			t.logger.Warn("tail cycle failed", "err", err, "retry_in", wait)
			if rerr := t.recordError(ctx, err); rerr != nil {
				t.logger.Error("cannot record log error", "err", rerr)
			}
		} else {
			backoff = t.opts.MinBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// cycle takes one checkpoint and processes entries up to it.
func (t *StaticCT) cycle(ctx context.Context) error {
	if !t.loaded {
		next, known, err := t.store.NextIndex(ctx, t.log.ID)
		if err != nil {
			return fmt.Errorf("loading log state: %w", err)
		}
		t.next, t.known, t.loaded = next, known, true
	}

	tree, err := t.src.Checkpoint(ctx)
	if err != nil {
		return fmt.Errorf("fetching checkpoint: %w", err)
	}

	if !t.known {
		if err := t.commit(ctx, tree.N, tree.N, nil); err != nil {
			return err
		}
		t.known = true
		t.logger.Info("new log, starting at current tree size", "next_index", tree.N)
		return nil
	}
	if t.next > tree.N {
		return fmt.Errorf("checkpoint size %d is behind next index %d", tree.N, t.next)
	}
	if t.next == tree.N {
		return t.commit(ctx, t.next, tree.N, nil)
	}

	var pending []store.Sighting
	processed := t.next
	lastFlush := time.Now()
	for i, e := range t.src.Entries(ctx, tree, t.next) {
		if i != processed {
			return fmt.Errorf("got entry %d, expected %d", i, processed)
		}
		if s, ok := t.process(i, e); ok {
			pending = append(pending, s)
		}
		processed = i + 1
		if processed-t.next >= int64(t.opts.FlushEvery) || time.Since(lastFlush) >= t.opts.FlushInterval {
			if err := t.commit(ctx, processed, tree.N, pending); err != nil {
				return err
			}
			pending, lastFlush = nil, time.Now()
		}
	}

	iterErr := t.src.Err()
	if processed > t.next || iterErr == nil {
		if err := t.commit(ctx, processed, tree.N, pending); err != nil {
			return err
		}
	}
	if iterErr != nil {
		return fmt.Errorf("fetching entries at %d: %w", processed, iterErr)
	}
	return nil
}

func (t *StaticCT) process(index int64, e *sunlight.LogEntry) (store.Sighting, bool) {
	c, err := cert.FromLogEntry(e)
	if err != nil {
		t.parseErrors++
		t.logger.Debug("skipping unparseable entry", "index", index, "err", err, "parse_errors", t.parseErrors)
		return store.Sighting{}, false
	}
	hits := t.watch.Load().Match(c.DNSNames)
	if len(hits) == 0 {
		return store.Sighting{}, false
	}
	return store.Sighting{
		Cert:         c,
		LogID:        t.log.ID,
		LeafIndex:    index,
		LogTimestamp: time.UnixMilli(e.Timestamp).UTC(),
		Hits:         hits,
	}, true
}

// commit ignores cancellation of ctx so that shutdown still persists progress.
func (t *StaticCT) commit(ctx context.Context, next, size int64, sightings []store.Sighting) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.opts.CommitTimeout)
	defer cancel()
	p := store.Progress{LogID: t.log.ID, URL: t.log.URL, NextIndex: next, CheckpointSize: size}
	if err := t.store.Commit(cctx, p, sightings); err != nil {
		return fmt.Errorf("committing progress at %d: %w", next, err)
	}
	if len(sightings) > 0 || next != t.next {
		t.logger.Debug("progress committed", "next_index", next, "checkpoint_size", size,
			"matches", len(sightings), "parse_errors", t.parseErrors)
	}
	t.next = next
	return nil
}

func (t *StaticCT) recordError(ctx context.Context, cause error) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.opts.CommitTimeout)
	defer cancel()
	return t.store.RecordError(cctx, t.log.ID, t.log.URL, cause)
}

type sunlightSource struct {
	c *sunlight.Client
}

// NewSunlightSource builds an EntrySource without an on-disk tile cache.
func NewSunlightSource(l loglist.Log, userAgent string, concurrency int, logger *slog.Logger) (EntrySource, error) {
	c, err := sunlight.NewClient(&sunlight.ClientConfig{
		MonitoringPrefix: l.URL,
		PublicKey:        l.PublicKey,
		UserAgent:        userAgent,
		ConcurrencyLimit: concurrency,
		Logger:           logger,
	})
	if err != nil {
		return nil, fmt.Errorf("creating sunlight client for %s: %w", l.URL, err)
	}
	return &sunlightSource{c: c}, nil
}

func (s *sunlightSource) Checkpoint(ctx context.Context) (tlog.Tree, error) {
	cp, _, err := s.c.Checkpoint(ctx)
	if err != nil {
		return tlog.Tree{}, err
	}
	return cp.Tree, nil
}

func (s *sunlightSource) Entries(ctx context.Context, tree tlog.Tree, start int64) iter.Seq2[int64, *sunlight.LogEntry] {
	return s.c.Entries(ctx, tree, start)
}

func (s *sunlightSource) Err() error { return s.c.Err() }
