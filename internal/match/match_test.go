package match

import (
	"slices"
	"testing"
)

func TestMatch(t *testing.T) {
	w := New([]string{"example.com", "corp.example.org", "Upper.Example.NET."})

	tests := []struct {
		name  string
		names []string
		want  []string
	}{
		{"equal", []string{"example.com"}, []string{"example.com"}},
		{"subdomain", []string{"www.example.com"}, []string{"example.com"}},
		{"deep subdomain", []string{"a.b.c.example.com"}, []string{"example.com"}},
		{"wildcard", []string{"*.example.com"}, []string{"example.com"}},
		{"wildcard on deeper watch", []string{"*.corp.example.org"}, []string{"corp.example.org"}},
		{"case and trailing dot", []string{"WWW.Example.COM."}, []string{"example.com"}},
		{"watch entry normalized", []string{"upper.example.net"}, []string{"upper.example.net"}},
		{"suffix not on label boundary", []string{"notexample.com"}, nil},
		{"watched name as prefix", []string{"example.com.evil.net"}, nil},
		{"parent of watched name", []string{"example.org"}, nil},
		{"sibling of watched name", []string{"other.example.org"}, nil},
		{"several hits deduplicated", []string{"www.example.com", "x.corp.example.org", "example.com"}, []string{"corp.example.org", "example.com"}},
		{"no names", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := w.Match(tt.names); !slices.Equal(got, tt.want) {
				t.Errorf("Match(%v) = %v, want %v", tt.names, got, tt.want)
			}
		})
	}
}

func TestEmptyWatchlist(t *testing.T) {
	var w *Watchlist
	if got := w.Match([]string{"example.com"}); got != nil {
		t.Fatalf("nil watchlist matched %v", got)
	}
	if got := New(nil).Match([]string{"example.com"}); got != nil {
		t.Fatalf("empty watchlist matched %v", got)
	}
}

func TestLive(t *testing.T) {
	l := NewLive()
	if l.Load().Len() != 0 {
		t.Fatal("new Live is not empty")
	}
	l.Store(New([]string{"example.com"}))
	if got := l.Load().Match([]string{"a.example.com"}); !slices.Equal(got, []string{"example.com"}) {
		t.Fatalf("got %v", got)
	}
}

func TestAncestors(t *testing.T) {
	got := Ancestors("a.b.example.com")
	want := []string{"a.b.example.com", "b.example.com", "example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("Ancestors = %v, want %v", got, want)
	}
}

func TestValidateFQDN(t *testing.T) {
	valid := []string{"example.com", "a-b.example.co.uk", "xn--bcher-kva.example", "1.example.com"}
	invalid := []string{
		"", "example", "Example.com", "https://example.com", "example.com/path", "example.com?x=1",
		"example.com.", "*.example.com", "-a.example.com", "a-.example.com", "a..example.com",
		"example.com:443", "exa_mple.com", "exämple.com",
	}
	for _, s := range valid {
		if err := ValidateFQDN(s); err != nil {
			t.Errorf("ValidateFQDN(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range invalid {
		if err := ValidateFQDN(s); err == nil {
			t.Errorf("ValidateFQDN(%q) = nil, want error", s)
		}
	}
}
