package tail

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"math/rand/v2"
	"regexp"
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
	FlushEvery      int           // commit after this many entries
	FlushInterval   time.Duration // or after this much time, whichever comes first
	PollInterval    time.Duration // wait between checkpoints once caught up
	MinBackoff      time.Duration
	MaxBackoff      time.Duration
	CommitTimeout   time.Duration
	SummaryInterval time.Duration // at most one progress line per interval

	// Immediate retries, on a new checkpoint, after a 404 on a partial tile.
	PartialTileRetries int
}

func DefaultOptions() Options {
	return Options{
		FlushEvery:      4096,
		FlushInterval:   5 * time.Second,
		PollInterval:    10 * time.Second,
		MinBackoff:      5 * time.Second,
		MaxBackoff:      10 * time.Minute,
		CommitTimeout:   30 * time.Second,
		SummaryInterval: time.Minute,

		PartialTileRetries: 3,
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
	now    func() time.Time

	loaded      bool
	known       bool
	next        int64
	parseErrors int64

	// progress since the last summary line
	lastSummary time.Time
	sumEntries  int64
	sumMatches  int
}

func NewStaticCT(l loglist.Log, src EntrySource, st Store, watch *match.Live, logger *slog.Logger, opts Options) *StaticCT {
	return &StaticCT{log: l, src: src, store: st, watch: watch, logger: logger, opts: opts, now: time.Now}
}

func (t *StaticCT) Run(ctx context.Context) {
	backoff := t.opts.MinBackoff
	partialRetries := 0
	for {
		err := t.cycle(ctx)
		if ctx.Err() != nil {
			return
		}
		if isPartialTileNotFound(err) && partialRetries < t.opts.PartialTileRetries {
			partialRetries++
			t.logger.Debug("partial tile gone, retrying on a new checkpoint", "err", err, "retry", partialRetries)
			continue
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
			partialRetries = 0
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
	if err := t.recordCheckpoint(ctx, tree.N); err != nil {
		return fmt.Errorf("recording checkpoint: %w", err)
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
	if t.known {
		t.sumEntries += next - t.next
		t.sumMatches += len(sightings)
	}
	t.next = next
	t.summarize(size)
	return nil
}

// summarize logs at most once per SummaryInterval, and only if entries were processed.
func (t *StaticCT) summarize(size int64) {
	now := t.now()
	if t.lastSummary.IsZero() {
		t.lastSummary = now
	}
	if t.sumEntries == 0 || now.Sub(t.lastSummary) < t.opts.SummaryInterval {
		return
	}
	t.logger.Info("tail progress", "next_index", t.next, "checkpoint_size", size, "lag", size-t.next,
		"entries", t.sumEntries, "matches", t.sumMatches, "parse_errors", t.parseErrors)
	t.lastSummary, t.sumEntries, t.sumMatches = now, 0, 0
}

func (t *StaticCT) recordCheckpoint(ctx context.Context, size int64) error {
	cctx, cancel := context.WithTimeout(ctx, t.opts.CommitTimeout)
	defer cancel()
	return t.store.RecordCheckpoint(cctx, t.log.ID, t.log.URL, size)
}

func (t *StaticCT) recordError(ctx context.Context, cause error) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.opts.CommitTimeout)
	defer cancel()
	return t.store.RecordError(cctx, t.log.ID, t.log.URL, cause)
}

// partialTile404 matches the error torchwood returns for a non-200, non-retried
// response, "<path>: unexpected status code <code>", on a partial tile path.
var partialTile404 = regexp.MustCompile(`\.p/\d+: unexpected status code 404\b`)

// isPartialTileNotFound reports a 404 on a partial tile, which a growing log
// may have replaced with the full tile since the checkpoint was read.
func isPartialTileNotFound(err error) bool {
	return err != nil && partialTile404.MatchString(err.Error())
}

type sunlightSource struct {
	c *sunlight.Client
}

// NewSunlightSource builds an EntrySource without an on-disk tile cache. The
// client logs only warnings and errors, unless logger is enabled for debug.
func NewSunlightSource(l loglist.Log, userAgent string, concurrency int, logger *slog.Logger) (EntrySource, error) {
	c, err := sunlight.NewClient(&sunlight.ClientConfig{
		MonitoringPrefix: l.URL,
		PublicKey:        l.PublicKey,
		UserAgent:        userAgent,
		ConcurrencyLimit: concurrency,
		Logger:           slog.New(newMinLevelHandler(logger.Handler(), slog.LevelWarn)),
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
