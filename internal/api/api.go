package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebdraven/gjallarhorn/internal/match"
	"github.com/sebdraven/gjallarhorn/internal/store"
)

const (
	maxBodyBytes     = 8 << 20
	maxSourceLen     = 64
	defaultSource    = "api"
	defaultCertLimit = 500
	maxCertLimit     = 5000
)

type Store interface {
	ListWatch(ctx context.Context) ([]store.WatchEntry, error)
	ReplaceWatch(ctx context.Context, fqdns []string, source string) (added, removed int, err error)
	AddWatch(ctx context.Context, fqdn, source string) (bool, error)
	RemoveWatch(ctx context.Context, fqdn string) (bool, error)
	FindWatch(ctx context.Context, candidates []string) (*store.WatchEntry, error)
	QueryCerts(ctx context.Context, q store.CertQuery) ([]store.CertRecord, error)
	Status(ctx context.Context) (*store.Status, error)
}

type Server struct {
	store  Store
	watch  *match.Live
	token  [32]byte
	logger *slog.Logger

	// mu orders each watchlist write with the in-memory reload that follows it.
	mu sync.Mutex
}

func New(st Store, watch *match.Live, token string, logger *slog.Logger) *Server {
	return &Server{store: st, watch: watch, token: sha256.Sum256([]byte(token)), logger: logger}
}

func (s *Server) Handler() http.Handler {
	v1 := http.NewServeMux()
	v1.HandleFunc("GET /v1/watch", s.listWatch)
	v1.HandleFunc("PUT /v1/watch", s.replaceWatch)
	v1.HandleFunc("PUT /v1/watch/{fqdn}", s.addWatch)
	v1.HandleFunc("DELETE /v1/watch/{fqdn}", s.removeWatch)
	v1.HandleFunc("GET /v1/certs", s.certs)
	v1.HandleFunc("GET /v1/status", s.status)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.Handle("/", s.authenticate(v1))
	return mux
}

// ReloadWatch refreshes the in-memory watchlist from the store.
func (s *Server) ReloadWatch(ctx context.Context) error {
	entries, err := s.store.ListWatch(ctx)
	if err != nil {
		return fmt.Errorf("loading watchlist: %w", err)
	}
	fqdns := make([]string, len(entries))
	for i, e := range entries {
		fqdns[i] = e.FQDN
	}
	s.watch.Store(match.New(fqdns))
	return nil
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Hashing first keeps the comparison constant-time regardless of length.
		sum := sha256.Sum256([]byte(token))
		if !ok || subtle.ConstantTimeCompare(sum[:], s.token[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gjallarhorn"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type watchListResponse struct {
	Count   int                `json:"count"`
	Domains []store.WatchEntry `json:"domains"`
}

func (s *Server) listWatch(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListWatch(r.Context())
	if err != nil {
		s.internalError(w, "listing watchlist", err)
		return
	}
	if entries == nil {
		entries = []store.WatchEntry{}
	}
	writeJSON(w, http.StatusOK, watchListResponse{Count: len(entries), Domains: entries})
}

type replaceResponse struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Total   int `json:"total"`
}

func (s *Server) replaceWatch(w http.ResponseWriter, r *http.Request) {
	source, ok := sourceParam(w, r)
	if !ok {
		return
	}
	var fqdns []string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&fqdns); err != nil || fqdns == nil {
		writeError(w, http.StatusBadRequest, "body must be a JSON array of FQDNs")
		return
	}
	seen := make(map[string]bool, len(fqdns))
	clean := make([]string, 0, len(fqdns))
	var invalid []string
	for _, f := range fqdns {
		if err := match.ValidateFQDN(f); err != nil {
			invalid = append(invalid, fmt.Sprintf("%q: %v", f, err))
			continue
		}
		if !seen[f] {
			seen[f] = true
			clean = append(clean, f)
		}
	}
	if len(invalid) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid fqdn", "invalid": invalid})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	added, removed, err := s.store.ReplaceWatch(r.Context(), clean, source)
	if err != nil {
		s.internalError(w, "replacing watchlist", err)
		return
	}
	if err := s.ReloadWatch(r.Context()); err != nil {
		s.internalError(w, "reloading watchlist", err)
		return
	}
	writeJSON(w, http.StatusOK, replaceResponse{Added: added, Removed: removed, Total: len(clean)})
}

func (s *Server) addWatch(w http.ResponseWriter, r *http.Request) {
	fqdn, ok := fqdnPath(w, r)
	if !ok {
		return
	}
	source, ok := sourceParam(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	created, err := s.store.AddWatch(r.Context(), fqdn, source)
	if err != nil {
		s.internalError(w, "adding to watchlist", err)
		return
	}
	if err := s.ReloadWatch(r.Context()); err != nil {
		s.internalError(w, "reloading watchlist", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"fqdn": fqdn, "created": created})
}

func (s *Server) removeWatch(w http.ResponseWriter, r *http.Request) {
	fqdn, ok := fqdnPath(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed, err := s.store.RemoveWatch(r.Context(), fqdn)
	if err != nil {
		s.internalError(w, "removing from watchlist", err)
		return
	}
	if err := s.ReloadWatch(r.Context()); err != nil {
		s.internalError(w, "reloading watchlist", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"fqdn": fqdn, "removed": removed})
}

type watchInfo struct {
	Watched bool       `json:"watched"`
	FQDN    string     `json:"fqdn,omitempty"` // watched entry covering the domain
	Since   *time.Time `json:"since,omitempty"`
}

type certsResponse struct {
	Domain            string             `json:"domain"`
	IncludeSubdomains bool               `json:"include_subdomains"`
	Since             *time.Time         `json:"since"`
	Watch             watchInfo          `json:"watch"`
	Count             int                `json:"count"`
	Truncated         bool               `json:"truncated"`
	Certs             []store.CertRecord `json:"certs"`
}

func (s *Server) certs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domain := q.Get("domain")
	if err := match.ValidateFQDN(domain); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid domain %q: %v", domain, err))
		return
	}
	include := false
	if v := q.Get("include_subdomains"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "include_subdomains must be a boolean")
			return
		}
		include = b
	}
	var since *time.Time
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be an RFC 3339 timestamp")
			return
		}
		t = t.UTC()
		since = &t
	}
	limit := defaultCertLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxCertLimit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be between 1 and %d", maxCertLimit))
			return
		}
		limit = n
	}

	entry, err := s.store.FindWatch(r.Context(), match.Ancestors(domain))
	if err != nil {
		s.internalError(w, "looking up watchlist", err)
		return
	}
	certs, err := s.store.QueryCerts(r.Context(), store.CertQuery{
		Domain: domain, IncludeSubdomains: include, Since: since, Limit: limit + 1,
	})
	if err != nil {
		s.internalError(w, "querying certificates", err)
		return
	}
	resp := certsResponse{Domain: domain, IncludeSubdomains: include, Since: since, Certs: certs}
	if len(resp.Certs) > limit {
		resp.Certs, resp.Truncated = resp.Certs[:limit], true
	}
	if resp.Certs == nil {
		resp.Certs = []store.CertRecord{}
	}
	resp.Count = len(resp.Certs)
	if entry != nil {
		added := entry.AddedAt.UTC()
		resp.Watch = watchInfo{Watched: true, FQDN: entry.FQDN, Since: &added}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.Status(r.Context())
	if err != nil {
		s.internalError(w, "reading status", err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func fqdnPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	fqdn := r.PathValue("fqdn")
	if err := match.ValidateFQDN(fqdn); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid fqdn %q: %v", fqdn, err))
		return "", false
	}
	return fqdn, true
}

func sourceParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	source := r.URL.Query().Get("source")
	if source == "" {
		return defaultSource, true
	}
	if len(source) > maxSourceLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("source longer than %d bytes", maxSourceLen))
		return "", false
	}
	return source, true
}

func (s *Server) internalError(w http.ResponseWriter, what string, err error) {
	s.logger.Error(what, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
