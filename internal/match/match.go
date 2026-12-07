package match

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
)

// Watchlist is immutable; swap a new one into a Live to change it.
type Watchlist struct {
	set map[string]struct{}
}

func New(fqdns []string) *Watchlist {
	set := make(map[string]struct{}, len(fqdns))
	for _, f := range fqdns {
		if n := Normalize(f); n != "" {
			set[n] = struct{}{}
		}
	}
	return &Watchlist{set: set}
}

func (w *Watchlist) Len() int {
	if w == nil {
		return 0
	}
	return len(w.set)
}

// Match returns the watched FQDNs equal to, or a parent of, any of names,
// sorted and deduplicated.
func (w *Watchlist) Match(names []string) []string {
	if w.Len() == 0 {
		return nil
	}
	var hits []string
	for _, name := range names {
		n := Normalize(name)
		for {
			if _, ok := w.set[n]; ok {
				hits = append(hits, n)
			}
			i := strings.IndexByte(n, '.')
			if i < 0 {
				break
			}
			n = n[i+1:]
		}
	}
	slices.Sort(hits)
	return slices.Compact(hits)
}

// Normalize lowercases name and strips a trailing dot and a leading "*." label.
func Normalize(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	return strings.TrimPrefix(n, "*.")
}

// Ancestors returns fqdn followed by each parent domain that still contains a dot.
func Ancestors(fqdn string) []string {
	out := []string{fqdn}
	for {
		i := strings.IndexByte(fqdn, '.')
		if i < 0 {
			return out
		}
		fqdn = fqdn[i+1:]
		if !strings.Contains(fqdn, ".") {
			return out
		}
		out = append(out, fqdn)
	}
}

// ValidateFQDN accepts only lowercase host names with at least one dot,
// no scheme, path, port, wildcard or trailing dot.
func ValidateFQDN(s string) error {
	switch {
	case s == "":
		return errors.New("empty")
	case strings.Contains(s, "://"):
		return errors.New("must not include a scheme")
	case strings.ContainsAny(s, "/?#"):
		return errors.New("must not include a path")
	case s != strings.ToLower(s):
		return errors.New("must be lowercase")
	case strings.HasSuffix(s, "."):
		return errors.New("must not end with a dot")
	case len(s) > 253:
		return errors.New("longer than 253 characters")
	case !strings.Contains(s, "."):
		return errors.New("must contain at least one dot")
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("empty or oversized label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("label starts or ends with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("invalid character")
			}
		}
	}
	return nil
}

// Live holds the current watchlist for concurrent readers.
type Live struct {
	p atomic.Pointer[Watchlist]
}

func NewLive() *Live {
	l := &Live{}
	l.p.Store(New(nil))
	return l
}

func (l *Live) Load() *Watchlist   { return l.p.Load() }
func (l *Live) Store(w *Watchlist) { l.p.Store(w) }
