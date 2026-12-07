package tail

import (
	"context"
	"log/slog"
	"sync"

	"github.com/sebdraven/gjallarhorn/internal/loglist"
	"github.com/sebdraven/gjallarhorn/internal/store"
)

// Tailer follows one log until ctx is cancelled, and has persisted its
// progress by the time Run returns.
type Tailer interface {
	Run(ctx context.Context)
}

// Factory builds the Tailer matching the log's Kind.
type Factory func(loglist.Log) (Tailer, error)

// Store is the persistence a Tailer needs.
type Store interface {
	NextIndex(ctx context.Context, logID string) (int64, bool, error)
	Commit(ctx context.Context, p store.Progress, sightings []store.Sighting) error
	RecordCheckpoint(ctx context.Context, logID, url string, size int64) error
	RecordError(ctx context.Context, logID, url string, err error) error
}

// Manager runs one Tailer per log and reconciles them with each new log list.
type Manager struct {
	ctx     context.Context
	factory Factory
	logger  *slog.Logger

	mu      sync.Mutex
	running map[string]*handle
	stopped bool
}

type handle struct {
	fingerprint string
	cancel      context.CancelFunc
	done        chan struct{}
}

func NewManager(ctx context.Context, factory Factory, logger *slog.Logger) *Manager {
	return &Manager{ctx: ctx, factory: factory, logger: logger, running: map[string]*handle{}}
}

// Sync starts tailers for new logs and stops those whose log disappeared or changed.
func (m *Manager) Sync(logs []loglist.Log) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}

	want := make(map[string]loglist.Log, len(logs))
	for _, l := range logs {
		want[l.ID] = l
	}
	for id, h := range m.running {
		if l, ok := want[id]; !ok || l.Fingerprint() != h.fingerprint {
			h.cancel()
			<-h.done
			delete(m.running, id)
			m.logger.Info("tailer stopped", "log_id", id)
		}
	}
	for id, l := range want {
		if _, ok := m.running[id]; ok {
			continue
		}
		t, err := m.factory(l)
		if err != nil {
			m.logger.Error("cannot create tailer", "log_id", id, "log_url", l.URL, "err", err)
			continue
		}
		ctx, cancel := context.WithCancel(m.ctx)
		h := &handle{fingerprint: l.Fingerprint(), cancel: cancel, done: make(chan struct{})}
		go func() {
			defer close(h.done)
			t.Run(ctx)
		}()
		m.running[id] = h
		m.logger.Info("tailer started", "log_id", id, "log_url", l.URL, "kind", l.Kind, "state", l.State)
	}
}

// Stop cancels every tailer and waits until each has persisted its progress.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for _, h := range m.running {
		h.cancel()
	}
	for id, h := range m.running {
		<-h.done
		delete(m.running, id)
	}
}
