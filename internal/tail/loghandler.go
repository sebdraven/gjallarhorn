package tail

import (
	"context"
	"log/slog"
)

// minLevelHandler drops records below level, unless the wrapped handler is
// enabled for debug, in which case it lets everything through.
type minLevelHandler struct {
	inner slog.Handler
	level slog.Level
}

func newMinLevelHandler(inner slog.Handler, level slog.Level) slog.Handler {
	return &minLevelHandler{inner: inner, level: level}
}

func (h *minLevelHandler) Enabled(ctx context.Context, l slog.Level) bool {
	if l < h.level && !h.inner.Enabled(ctx, slog.LevelDebug) {
		return false
	}
	return h.inner.Enabled(ctx, l)
}

func (h *minLevelHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.inner.Handle(ctx, r)
}

func (h *minLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &minLevelHandler{inner: h.inner.WithAttrs(attrs), level: h.level}
}

func (h *minLevelHandler) WithGroup(name string) slog.Handler {
	return &minLevelHandler{inner: h.inner.WithGroup(name), level: h.level}
}
