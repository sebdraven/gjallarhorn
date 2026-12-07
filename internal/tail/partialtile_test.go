package tail

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/sunlight"
	"golang.org/x/mod/sumdb/tlog"
)

var (
	errPartial404 = errors.New("tile/data/x001/234.p/17: unexpected status code 404")
	errFull404    = errors.New("tile/data/x001/234: unexpected status code 404")
)

func TestIsPartialTileNotFound(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errPartial404, true},
		{fmt.Errorf("fetching entries at 300: %w", errPartial404), true},
		{errors.New("tile/0/x001/234.p/17: unexpected status code 404"), true},
		{errors.New("tile/names/x001/234.p/17: unexpected status code 404"), true},
		{errFull404, false},
		{errors.New("tile/data/x001/234.p/17: unexpected status code 403"), false},
		{errors.New("tile/data/x001/234.p/17: unexpected status code 503"), false},
		{errors.New("tile/data/x001/234.p/17: context deadline exceeded"), false},
		{errors.New("sunlight: failed to fetch checkpoint: checkpoint: unexpected status code 404"), false},
	}
	for _, tt := range tests {
		if got := isPartialTileNotFound(tt.err); got != tt.want {
			t.Errorf("isPartialTileNotFound(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestCheckpointRecordedWhenReadFails(t *testing.T) {
	src := &fakeSource{tree: tlog.Tree{N: 10}, entries: newEntries(t, 10, nil), stopAt: 5}
	st := &fakeStore{next: 5, known: true}
	tl := newTailer(src, st)

	if err := tl.cycle(context.Background()); err == nil {
		t.Fatal("expected the read to fail")
	}
	if len(st.commits) != 0 {
		t.Fatalf("commits = %+v, want none", st.commits)
	}
	if !slices.Equal(st.checkpoints, []int64{10}) {
		t.Fatalf("recorded checkpoints = %v, want [10]", st.checkpoints)
	}
}

// scriptedSource fails the read of cycle n with errs[n]; past the end of
// errs, or on a nil entry, the read succeeds without entries.
type scriptedSource struct {
	mu          sync.Mutex
	errs        []error
	checkpoints int
	err         error
}

func (s *scriptedSource) Checkpoint(context.Context) (tlog.Tree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkpoints++
	return tlog.Tree{N: 1}, nil
}

func (s *scriptedSource) Entries(context.Context, tlog.Tree, int64) iter.Seq2[int64, *sunlight.LogEntry] {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = nil
	if n := s.checkpoints - 1; n < len(s.errs) {
		s.err = s.errs[n]
	}
	return func(func(int64, *sunlight.LogEntry) bool) {}
}

func (s *scriptedSource) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// runUntilRecordedError runs a tailer over errs until its first RecordError,
// and returns how many checkpoints it fetched by then and the recorded error.
// The backoff is an hour, so only immediate retries can reach later cycles.
func runUntilRecordedError(t *testing.T, errs ...error) (int, error) {
	t.Helper()
	src := &scriptedSource{errs: errs}
	st := &fakeStore{known: true, errAdded: make(chan struct{}, 1)}
	tl := newTailer(src, st)
	tl.opts.MinBackoff = time.Hour
	tl.opts.PollInterval = time.Millisecond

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

	src.mu.Lock()
	defer src.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.errs) != 1 {
		t.Fatalf("recorded errors = %v, want one", st.errs)
	}
	return src.checkpoints, st.errs[0]
}

func TestPartialTile404RetriedThenRecorded(t *testing.T) {
	n, err := runUntilRecordedError(t, errPartial404, errPartial404, errPartial404, errPartial404)
	if n != 4 {
		t.Fatalf("error recorded after %d checkpoints, want 4 (three immediate retries)", n)
	}
	if !strings.Contains(err.Error(), ".p/17") {
		t.Fatalf("recorded error = %v, want the partial tile 404", err)
	}
}

func TestPartialTileRetriesResetAfterSuccess(t *testing.T) {
	n, _ := runUntilRecordedError(t, errPartial404, errPartial404, nil,
		errPartial404, errPartial404, errPartial404, errPartial404)
	if n != 7 {
		t.Fatalf("error recorded after %d checkpoints, want 7", n)
	}
}

func TestFullTile404NotRetried(t *testing.T) {
	n, err := runUntilRecordedError(t, errFull404, errPartial404)
	if n != 1 {
		t.Fatalf("error recorded after %d checkpoints, want 1", n)
	}
	if !strings.Contains(err.Error(), "234: unexpected status code 404") {
		t.Fatalf("recorded error = %v, want the full tile 404", err)
	}
}
