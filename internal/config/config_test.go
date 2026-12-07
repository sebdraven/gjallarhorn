package config

import (
	"log/slog"
	"strings"
	"testing"
)

func lookup(extra map[string]string) func(string) (string, bool) {
	env := map[string]string{
		"GJALLARHORN_PG_DSN":  "postgres://u:p@localhost/db",
		"GJALLARHORN_TOKEN":   "secret",
		"GJALLARHORN_CONTACT": "ops@example.com",
	}
	for k, v := range extra {
		env[k] = v
	}
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func TestLogLevel(t *testing.T) {
	tests := []struct {
		value string
		set   bool
		want  slog.Level
	}{
		{set: false, want: slog.LevelInfo},
		{value: "", set: true, want: slog.LevelInfo},
		{value: "debug", set: true, want: slog.LevelDebug},
		{value: "info", set: true, want: slog.LevelInfo},
		{value: "warn", set: true, want: slog.LevelWarn},
		{value: "error", set: true, want: slog.LevelError},
		{value: "DEBUG", set: true, want: slog.LevelDebug},
		{value: "Warn", set: true, want: slog.LevelWarn},
		{value: " Error ", set: true, want: slog.LevelError},
	}
	for _, tt := range tests {
		extra := map[string]string{}
		if tt.set {
			extra["GJALLARHORN_LOG_LEVEL"] = tt.value
		}
		c, err := Load(lookup(extra))
		if err != nil {
			t.Fatalf("%q: %v", tt.value, err)
		}
		if c.LogLevel != tt.want {
			t.Errorf("%q: level = %v, want %v", tt.value, c.LogLevel, tt.want)
		}
	}
}

func TestInvalidLogLevel(t *testing.T) {
	for _, v := range []string{"verbose", "warning", "trace", "0"} {
		_, err := Load(lookup(map[string]string{"GJALLARHORN_LOG_LEVEL": v}))
		if err == nil || !strings.Contains(err.Error(), "GJALLARHORN_LOG_LEVEL") {
			t.Errorf("%q: err = %v, want a GJALLARHORN_LOG_LEVEL error", v, err)
		}
	}
}
