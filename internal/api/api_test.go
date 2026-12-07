package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebdraven/gjallarhorn/internal/match"
	"github.com/sebdraven/gjallarhorn/internal/store"
)

const testToken = "s3cret-token"

type fakeStore struct {
	mu    sync.Mutex
	watch map[string]store.WatchEntry
}

func newFakeStore(fqdns ...string) *fakeStore {
	s := &fakeStore{watch: map[string]store.WatchEntry{}}
	for _, f := range fqdns {
		s.watch[f] = store.WatchEntry{FQDN: f, Source: "seed", AddedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	}
	return s
}

func (s *fakeStore) ListWatch(context.Context) ([]store.WatchEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.WatchEntry
	for _, e := range s.watch {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b store.WatchEntry) int { return strings.Compare(a.FQDN, b.FQDN) })
	return out, nil
}

func (s *fakeStore) ReplaceWatch(_ context.Context, fqdns []string, source string) (int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	added, removed := 0, 0
	for f := range s.watch {
		if !slices.Contains(fqdns, f) {
			delete(s.watch, f)
			removed++
		}
	}
	for _, f := range fqdns {
		if _, ok := s.watch[f]; !ok {
			s.watch[f] = store.WatchEntry{FQDN: f, Source: source, AddedAt: time.Now()}
			added++
		}
	}
	return added, removed, nil
}

func (s *fakeStore) AddWatch(_ context.Context, fqdn, source string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.watch[fqdn]; ok {
		return false, nil
	}
	s.watch[fqdn] = store.WatchEntry{FQDN: fqdn, Source: source, AddedAt: time.Now()}
	return true, nil
}

func (s *fakeStore) RemoveWatch(_ context.Context, fqdn string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.watch[fqdn]
	delete(s.watch, fqdn)
	return ok, nil
}

func (s *fakeStore) FindWatch(_ context.Context, candidates []string) (*store.WatchEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range candidates {
		if e, ok := s.watch[c]; ok {
			return &e, nil
		}
	}
	return nil, nil
}

func (s *fakeStore) QueryCerts(context.Context, store.CertQuery) ([]store.CertRecord, error) {
	return nil, nil
}

func (s *fakeStore) Status(context.Context) (*store.Status, error) {
	return &store.Status{Logs: []store.LogStatus{}}, nil
}

func newServer(t *testing.T, st *fakeStore) (*Server, *match.Live) {
	t.Helper()
	live := match.NewLive()
	srv := New(st, live, testToken, slog.New(slog.DiscardHandler))
	if err := srv.ReloadWatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	return srv, live
}

func do(t *testing.T, h http.Handler, method, target, body, auth string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthentication(t *testing.T) {
	srv, _ := newServer(t, newFakeStore())
	h := srv.Handler()

	if rec := do(t, h, "GET", "/healthz", "", ""); rec.Code != http.StatusOK {
		t.Errorf("/healthz without token = %d, want 200", rec.Code)
	}
	for _, auth := range []string{"", "Bearer wrong", "Bearer " + testToken + "x", "Basic " + testToken, testToken} {
		if rec := do(t, h, "GET", "/v1/watch", "", auth); rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q = %d, want 401", auth, rec.Code)
		}
	}
	if rec := do(t, h, "GET", "/v1/status", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("/v1/status without token = %d, want 401", rec.Code)
	}
	if rec := do(t, h, "GET", "/v1/nope", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown route without token = %d, want 401", rec.Code)
	}
	if rec := do(t, h, "GET", "/v1/watch", "", "Bearer "+testToken); rec.Code != http.StatusOK {
		t.Errorf("valid token = %d, want 200", rec.Code)
	}
}

func TestFQDNValidation(t *testing.T) {
	srv, _ := newServer(t, newFakeStore())
	h := srv.Handler()
	auth := "Bearer " + testToken

	bad := []struct{ method, target, body string }{
		{"PUT", "/v1/watch/Example.com", ""},
		{"PUT", "/v1/watch/localhost", ""},
		{"PUT", "/v1/watch/*.example.com", ""},
		{"DELETE", "/v1/watch/example.com.", ""},
		{"GET", "/v1/certs?domain=https://example.com", ""},
		{"GET", "/v1/certs?domain=example.com/path", ""},
		{"GET", "/v1/certs?domain=", ""},
		{"PUT", "/v1/watch", `["example.com", "https://bad.example.com"]`},
		{"PUT", "/v1/watch", `["EXAMPLE.org"]`},
		{"PUT", "/v1/watch", `null`},
		{"PUT", "/v1/watch", `{"fqdns": ["example.com"]}`},
	}
	for _, b := range bad {
		if rec := do(t, h, b.method, b.target, b.body, auth); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s %s = %d, want 400", b.method, b.target, b.body, rec.Code)
		}
	}
	if rec := do(t, h, "PUT", "/v1/watch/example.com", "", auth); rec.Code != http.StatusOK {
		t.Errorf("valid PUT = %d, want 200", rec.Code)
	}
}

func TestReplaceWatchlist(t *testing.T) {
	st := newFakeStore("a.example.com", "b.example.com")
	srv, live := newServer(t, st)
	h := srv.Handler()

	rec := do(t, h, "PUT", "/v1/watch?source=heimdall", `["b.example.com", "c.example.com", "c.example.com"]`, "Bearer "+testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var resp replaceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp != (replaceResponse{Added: 1, Removed: 1, Total: 2}) {
		t.Fatalf("response = %+v", resp)
	}

	entries, _ := st.ListWatch(context.Background())
	var got []string
	for _, e := range entries {
		got = append(got, e.FQDN)
	}
	if !slices.Equal(got, []string{"b.example.com", "c.example.com"}) {
		t.Fatalf("store watchlist = %v", got)
	}
	if st.watch["c.example.com"].Source != "heimdall" {
		t.Errorf("source = %q", st.watch["c.example.com"].Source)
	}
	if live.Load().Match([]string{"x.a.example.com"}) != nil {
		t.Error("in-memory watchlist still matches a removed domain")
	}
	if got := live.Load().Match([]string{"x.c.example.com"}); !slices.Equal(got, []string{"c.example.com"}) {
		t.Errorf("in-memory watchlist does not match an added domain: %v", got)
	}

	rec = do(t, h, "PUT", "/v1/watch", `[]`, "Bearer "+testToken)
	if rec.Code != http.StatusOK || live.Load().Len() != 0 {
		t.Fatalf("empty replace: status %d, size %d", rec.Code, live.Load().Len())
	}
}

func TestUnitWatchIsIdempotent(t *testing.T) {
	srv, live := newServer(t, newFakeStore())
	h := srv.Handler()
	auth := "Bearer " + testToken

	for i, want := range []bool{true, false} {
		rec := do(t, h, "PUT", "/v1/watch/example.com", "", auth)
		var body struct{ Created bool }
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusOK || body.Created != want {
			t.Fatalf("PUT #%d: status %d, created %v", i, rec.Code, body.Created)
		}
	}
	if live.Load().Len() != 1 {
		t.Fatalf("watchlist size = %d", live.Load().Len())
	}
	for i, want := range []bool{true, false} {
		rec := do(t, h, "DELETE", "/v1/watch/example.com", "", auth)
		var body struct{ Removed bool }
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusOK || body.Removed != want {
			t.Fatalf("DELETE #%d: status %d, removed %v", i, rec.Code, body.Removed)
		}
	}
	if live.Load().Len() != 0 {
		t.Fatalf("watchlist size = %d", live.Load().Len())
	}
}

func TestCertsForUnwatchedDomain(t *testing.T) {
	srv, _ := newServer(t, newFakeStore("example.com"))
	h := srv.Handler()
	auth := "Bearer " + testToken

	rec := do(t, h, "GET", "/v1/certs?domain=nope.org", "", auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var resp certsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Watch.Watched || resp.Watch.Since != nil {
		t.Errorf("watch = %+v, want unwatched", resp.Watch)
	}
	if resp.Certs == nil || len(resp.Certs) != 0 || resp.Count != 0 {
		t.Errorf("certs = %v, want an empty array", resp.Certs)
	}
	if !strings.Contains(rec.Body.String(), `"certs":[]`) {
		t.Errorf("certs not serialised as []: %s", rec.Body)
	}

	rec = do(t, h, "GET", "/v1/certs?domain=www.example.com&include_subdomains=true&since=2026-01-01T00:00:00Z", "", auth)
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Watch.Watched || resp.Watch.FQDN != "example.com" || resp.Watch.Since == nil {
		t.Errorf("watch = %+v, want covered by example.com", resp.Watch)
	}

	for _, q := range []string{"include_subdomains=maybe", "since=yesterday", "limit=0"} {
		if rec := do(t, h, "GET", "/v1/certs?domain=example.com&"+q, "", auth); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", q, rec.Code)
		}
	}
}
