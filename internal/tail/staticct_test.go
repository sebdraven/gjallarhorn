package tail

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"iter"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"filippo.io/sunlight"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/sebdraven/gjallarhorn/internal/loglist"
	"github.com/sebdraven/gjallarhorn/internal/match"
	"github.com/sebdraven/gjallarhorn/internal/store"
)

type fakeSource struct {
	tree    tlog.Tree
	entries []*sunlight.LogEntry
	stopAt  int64 // when > 0, iteration fails on reaching this index
	starts  []int64
	err     error
}

func (f *fakeSource) Checkpoint(context.Context) (tlog.Tree, error) { return f.tree, nil }

func (f *fakeSource) Entries(_ context.Context, tree tlog.Tree, start int64) iter.Seq2[int64, *sunlight.LogEntry] {
	f.starts = append(f.starts, start)
	f.err = nil
	return func(yield func(int64, *sunlight.LogEntry) bool) {
		for i := start; i < tree.N; i++ {
			if f.stopAt > 0 && i == f.stopAt {
				f.err = errors.New("429 Too Many Requests")
				return
			}
			if !yield(i, f.entries[i]) {
				return
			}
		}
	}
}

func (f *fakeSource) Err() error { return f.err }

type commitCall struct {
	progress store.Progress
	indexes  []int64
}

type fakeStore struct {
	mu          sync.Mutex
	next        int64
	known       bool
	commits     []commitCall
	checkpoints []int64
	errs        []error
	errAdded    chan struct{}
}

func (s *fakeStore) NextIndex(context.Context, string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next, s.known, nil
}

func (s *fakeStore) Commit(_ context.Context, p store.Progress, sightings []store.Sighting) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := commitCall{progress: p}
	for _, si := range sightings {
		c.indexes = append(c.indexes, si.LeafIndex)
	}
	s.commits = append(s.commits, c)
	s.next, s.known = p.NextIndex, true
	return nil
}

func (s *fakeStore) RecordCheckpoint(_ context.Context, _, _ string, size int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkpoints = append(s.checkpoints, size)
	return nil
}

func (s *fakeStore) RecordError(_ context.Context, _, _ string, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, err)
	if s.errAdded != nil {
		s.errAdded <- struct{}{}
	}
	return nil
}

func (s *fakeStore) written() []int64 {
	var all []int64
	for _, c := range s.commits {
		all = append(all, c.indexes...)
	}
	return all
}

// checkOrdering fails if a commit moved next_index past a matching entry at
// or after from whose sighting had not been written by that commit or before.
func checkOrdering(t *testing.T, s *fakeStore, matching []int64, from int64) {
	t.Helper()
	var written []int64
	for n, c := range s.commits {
		written = append(written, c.indexes...)
		for _, m := range matching {
			if m >= from && m < c.progress.NextIndex && !slices.Contains(written, m) {
				t.Errorf("commit %d set next_index %d before entry %d was written", n, c.progress.NextIndex, m)
			}
		}
	}
}

func makeDER(t *testing.T, key *ecdsa.PrivateKey, names ...string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// newEntries builds n entries: matching indexes name www.example.com,
// index 7 is unparseable, the others name an unwatched domain.
func newEntries(t *testing.T, n int64, matching []int64) []*sunlight.LogEntry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]*sunlight.LogEntry, n)
	for i := range n {
		e := &sunlight.LogEntry{LeafIndex: i, Timestamp: 1_780_000_000_000 + i}
		switch {
		case slices.Contains(matching, i):
			e.Certificate = makeDER(t, key, "www.example.com")
		case i == 7:
			e.Certificate = []byte("not a certificate")
		default:
			e.Certificate = makeDER(t, key, "unrelated.org")
		}
		entries[i] = e
	}
	return entries
}

func newTailer(src EntrySource, st Store) *StaticCT {
	live := match.NewLive()
	live.Store(match.New([]string{"example.com"}))
	opts := DefaultOptions()
	opts.FlushEvery = 2
	opts.FlushInterval = time.Hour
	l := loglist.Log{ID: "log-1", URL: "https://log.example/", Kind: loglist.KindStaticCT}
	return NewStaticCT(l, src, st, live, slog.New(slog.DiscardHandler), opts)
}

func TestResumesAtStoredNextIndex(t *testing.T) {
	matching := []int64{3, 6, 8}
	src := &fakeSource{tree: tlog.Tree{N: 10}, entries: newEntries(t, 10, matching)}
	st := &fakeStore{next: 5, known: true}
	tl := newTailer(src, st)

	if err := tl.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.starts, []int64{5}) {
		t.Fatalf("Entries started at %v, want [5]", src.starts)
	}
	if got := st.written(); !slices.Equal(got, []int64{6, 8}) {
		t.Fatalf("written sightings = %v, want [6 8]", got)
	}
	if last := st.commits[len(st.commits)-1].progress; last.NextIndex != 10 || last.CheckpointSize != 10 {
		t.Fatalf("last progress = %+v, want next 10, size 10", last)
	}
	if len(st.commits) < 2 {
		t.Fatalf("expected batched commits, got %d", len(st.commits))
	}
	if tl.parseErrors != 1 {
		t.Errorf("parseErrors = %d, want 1", tl.parseErrors)
	}
	checkOrdering(t, st, matching, 5)

	if err := tl.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(src.starts) != 1 {
		t.Fatalf("caught-up cycle read entries again: %v", src.starts)
	}
}

func TestUnknownLogStartsAtTreeSize(t *testing.T) {
	src := &fakeSource{tree: tlog.Tree{N: 42}}
	st := &fakeStore{}
	tl := newTailer(src, st)

	if err := tl.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(src.starts) != 0 {
		t.Fatalf("Entries called on first contact: %v", src.starts)
	}
	if len(st.commits) != 1 || st.commits[0].progress.NextIndex != 42 || len(st.commits[0].indexes) != 0 {
		t.Fatalf("commits = %+v, want one empty commit at 42", st.commits)
	}
}

func TestFailureKeepsProgressAndResumesAtIndexPlusOne(t *testing.T) {
	matching := []int64{2, 4, 6}
	src := &fakeSource{tree: tlog.Tree{N: 10}, entries: newEntries(t, 10, matching), stopAt: 5}
	st := &fakeStore{next: 0, known: true}
	tl := newTailer(src, st)

	if err := tl.cycle(context.Background()); err == nil {
		t.Fatal("expected the iteration error to surface")
	}
	if st.next != 5 {
		t.Fatalf("next_index after failure = %d, want 5 (last processed 4, plus one)", st.next)
	}
	if got := st.written(); !slices.Equal(got, []int64{2, 4}) {
		t.Fatalf("written = %v, want [2 4]", got)
	}

	src.stopAt = 0
	if err := tl.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.starts, []int64{0, 5}) {
		t.Fatalf("Entries started at %v, want [0 5]", src.starts)
	}
	if got := st.written(); !slices.Equal(got, []int64{2, 4, 6}) {
		t.Fatalf("written = %v, want [2 4 6]", got)
	}
	if st.next != 10 {
		t.Fatalf("next_index = %d, want 10", st.next)
	}
	checkOrdering(t, st, matching, 0)
}

func TestRunRecordsErrorAndPersistsOnCancel(t *testing.T) {
	src := &fakeSource{tree: tlog.Tree{N: 10}, entries: newEntries(t, 10, nil), stopAt: 3}
	st := &fakeStore{known: true, errAdded: make(chan struct{}, 1)}
	tl := newTailer(src, st)
	tl.opts.MinBackoff = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tl.Run(ctx)
	}()

	select {
	case <-st.errAdded:
	case <-time.After(10 * time.Second):
		t.Fatal("error was never recorded")
	}
	cancel()
	<-done

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.next != 3 {
		t.Fatalf("next_index = %d, want 3", st.next)
	}
	if len(st.errs) != 1 {
		t.Fatalf("recorded errors = %v", st.errs)
	}
}
