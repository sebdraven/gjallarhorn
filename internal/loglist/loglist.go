package loglist

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Kind string

// KindStaticCT is a c2sp.org/static-ct-api log. RFC 6962 logs will get their own kind.
const KindStaticCT Kind = "static-ct"

const maxListSize = 16 << 20

type Log struct {
	ID          string // base64 log_id, as published in the list
	Description string
	Operator    string
	Kind        Kind
	URL         string // monitoring prefix, always ending with "/"
	Key         []byte // DER SubjectPublicKeyInfo
	PublicKey   crypto.PublicKey
	State       string
}

// Fingerprint changes whenever a running tailer must be restarted.
func (l Log) Fingerprint() string {
	return strings.Join([]string{string(l.Kind), l.URL, base64.StdEncoding.EncodeToString(l.Key), l.State}, "|")
}

var keptStates = map[string]bool{"usable": true, "qualified": true}

type logList struct {
	Operators []struct {
		Name      string     `json:"name"`
		TiledLogs []tiledLog `json:"tiled_logs"`
	} `json:"operators"`
}

type tiledLog struct {
	Description      string                     `json:"description"`
	LogID            string                     `json:"log_id"`
	Key              string                     `json:"key"`
	MonitoringURL    string                     `json:"monitoring_url"`
	State            map[string]json.RawMessage `json:"state"`
	TemporalInterval *struct {
		EndExclusive time.Time `json:"end_exclusive"`
	} `json:"temporal_interval"`
}

// Parse returns the tiled logs that are usable or qualified and whose temporal
// interval has not ended. The interval bounds the NotAfter of accepted
// certificates, not the period the log is active: shards whose interval starts
// in the future already receive today's certificates, so start_inclusive is
// ignored. Logs without a temporal interval are kept. Entries that pass the
// filters but are malformed are returned in skipped.
func Parse(data []byte, now time.Time) (logs []Log, skipped []error, err error) {
	var ll logList
	if err := json.Unmarshal(data, &ll); err != nil {
		return nil, nil, fmt.Errorf("decoding log list: %w", err)
	}
	for _, op := range ll.Operators {
		for _, tl := range op.TiledLogs {
			state := stateName(tl.State)
			if !keptStates[state] {
				continue
			}
			if ti := tl.TemporalInterval; ti != nil && !now.Before(ti.EndExclusive) {
				continue
			}
			l, err := tl.toLog(op.Name, state)
			if err != nil {
				skipped = append(skipped, fmt.Errorf("log %q (%s): %w", tl.Description, tl.LogID, err))
				continue
			}
			logs = append(logs, l)
		}
	}
	return logs, skipped, nil
}

func stateName(state map[string]json.RawMessage) string {
	if len(state) != 1 {
		return ""
	}
	for k := range state {
		return k
	}
	return ""
}

func (tl tiledLog) toLog(operator, state string) (Log, error) {
	key, err := base64.StdEncoding.DecodeString(tl.Key)
	if err != nil {
		return Log{}, fmt.Errorf("decoding key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(key)
	if err != nil {
		return Log{}, fmt.Errorf("parsing key: %w", err)
	}
	id, err := base64.StdEncoding.DecodeString(tl.LogID)
	if err != nil {
		return Log{}, fmt.Errorf("decoding log_id: %w", err)
	}
	if sum := sha256.Sum256(key); !bytes.Equal(id, sum[:]) {
		return Log{}, errors.New("log_id does not match key")
	}
	u, err := url.Parse(tl.MonitoringURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Log{}, fmt.Errorf("invalid monitoring_url %q", tl.MonitoringURL)
	}
	prefix := tl.MonitoringURL
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return Log{
		ID:          tl.LogID,
		Description: tl.Description,
		Operator:    operator,
		Kind:        KindStaticCT,
		URL:         prefix,
		Key:         key,
		PublicKey:   pub,
		State:       state,
	}, nil
}

type Fetcher struct {
	Client    *http.Client
	URL       string
	UserAgent string
	Logger    *slog.Logger
}

func (f *Fetcher) Fetch(ctx context.Context) ([]Log, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching log list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching log list: %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListSize))
	if err != nil {
		return nil, fmt.Errorf("reading log list: %w", err)
	}
	logs, skipped, err := Parse(data, time.Now())
	if err != nil {
		return nil, err
	}
	for _, e := range skipped {
		f.Logger.Warn("skipping log list entry", "err", e)
	}
	// An empty result is far more likely a broken list than every log retiring at once.
	if len(logs) == 0 {
		return nil, errors.New("log list contains no usable tiled log")
	}
	return logs, nil
}

// Poll calls apply with a fresh list every interval until ctx is done.
// A failed fetch keeps the current tailers and is retried sooner.
func Poll(ctx context.Context, interval time.Duration, fetch func(context.Context) ([]Log, error), apply func([]Log), logger *slog.Logger) {
	const retry = 5 * time.Minute
	for {
		wait := interval
		logs, err := fetch(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			logger.Error("log list refresh failed", "err", err)
			wait = min(interval, retry)
		default:
			logger.Info("log list refreshed", "tiled_logs", len(logs))
			apply(logs)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
