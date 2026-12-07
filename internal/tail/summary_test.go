package tail

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"
)

func TestProgressSummary(t *testing.T) {
	src := &fakeSource{entries: newEntries(t, 18, []int64{3, 12})}
	st := &fakeStore{known: true}
	tl := newTailer(src, st)
	tl.opts.SummaryInterval = time.Minute
	var buf bytes.Buffer
	tl.logger = slog.New(slog.NewJSONHandler(&buf, nil))
	clock := time.Unix(1_800_000_000, 0)
	tl.now = func() time.Time { return clock }

	step := func(size int64, elapse time.Duration, wantLines int) []map[string]any {
		t.Helper()
		clock = clock.Add(elapse)
		src.tree = tlog.Tree{N: size}
		if err := tl.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
		var lines []map[string]any
		for _, m := range decodeLines(t, &buf) {
			if m["msg"] == "tail progress" {
				lines = append(lines, m)
			}
		}
		if len(lines) != wantLines {
			t.Fatalf("size %d, +%v: %d summary lines, want %d", size, elapse, len(lines), wantLines)
		}
		return lines
	}
	check := func(m map[string]any, want map[string]float64) {
		t.Helper()
		if m["level"] != "INFO" {
			t.Errorf("level = %v, want INFO", m["level"])
		}
		for k, v := range want {
			if got, _ := m[k].(float64); got != v {
				t.Errorf("%s = %v, want %v", k, m[k], v)
			}
		}
	}

	// Advances, but the interval has not elapsed.
	step(10, 0, 0)
	step(14, 30*time.Second, 0)

	lines := step(14, 31*time.Second, 1)
	check(lines[0], map[string]float64{
		"next_index": 14, "checkpoint_size": 14, "lag": 0,
		"entries": 14, "matches": 2, "parse_errors": 1,
	})

	// Nothing processed since the last line.
	step(14, 2*time.Minute, 1)

	lines = step(16, 0, 2)
	check(lines[1], map[string]float64{
		"next_index": 16, "checkpoint_size": 16, "lag": 0,
		"entries": 2, "matches": 0, "parse_errors": 1,
	})

	// Advances again within the interval.
	step(18, 30*time.Second, 2)
}

func TestNoSummaryForNewLog(t *testing.T) {
	src := &fakeSource{tree: tlog.Tree{N: 42}}
	tl := newTailer(src, &fakeStore{})
	tl.opts.SummaryInterval = 0
	var buf bytes.Buffer
	tl.logger = slog.New(slog.NewJSONHandler(&buf, nil))

	if err := tl.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, m := range decodeLines(t, &buf) {
		if m["msg"] == "tail progress" {
			t.Fatalf("summary emitted for a log seen for the first time: %v", m)
		}
	}
}
