package tail

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
)

func decodeLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// sunlightLogger mimics main.go and NewSunlightSource: an application logger
// carrying log_id and log_url, wrapped to keep warnings and above.
func sunlightLogger(appLevel slog.Level) (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	app := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: appLevel})).
		With("log_id", "log-1", "log_url", "https://log.example/")
	return slog.New(newMinLevelHandler(app.Handler(), slog.LevelWarn)), &buf
}

func TestMinLevelHandlerFiltersInfo(t *testing.T) {
	l, buf := sunlightLogger(slog.LevelInfo)
	l.Info("fetched resource", "path", "tile/0/000")
	l.With("k", "v").Info("fetched resource")
	l.WithGroup("g").Info("fetched resource")
	if buf.Len() != 0 {
		t.Fatalf("INFO records passed: %s", buf)
	}

	l.Warn("rate limited", "path", "checkpoint")
	lines := decodeLines(t, buf)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %s", len(lines), buf)
	}
	want := map[string]any{
		"level":   "WARN",
		"msg":     "rate limited",
		"log_id":  "log-1",
		"log_url": "https://log.example/",
		"path":    "checkpoint",
	}
	for k, v := range want {
		if lines[0][k] != v {
			t.Errorf("%s = %v, want %v", k, lines[0][k], v)
		}
	}
}

func TestMinLevelHandlerKeepsAppLevel(t *testing.T) {
	l, buf := sunlightLogger(slog.LevelError)
	l.Warn("rate limited")
	if buf.Len() != 0 {
		t.Fatalf("WARN passed with application level error: %s", buf)
	}
}

func TestMinLevelHandlerDebugLetsEverythingThrough(t *testing.T) {
	l, buf := sunlightLogger(slog.LevelDebug)
	l.Debug("d")
	l.Info("fetched resource")
	l.With("k", "v").Info("fetched resource")
	l.Warn("w")
	lines := decodeLines(t, buf)
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4: %s", len(lines), buf)
	}
	for _, m := range lines {
		if m["log_id"] != "log-1" || m["log_url"] != "https://log.example/" {
			t.Errorf("attributes lost: %v", m)
		}
	}
}
