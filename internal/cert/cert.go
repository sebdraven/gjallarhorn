package cert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"filippo.io/sunlight"
)

type Cert struct {
	SHA256    string // lowercase hex of the DER that was parsed
	Serial    string // lowercase hex
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
	IsPrecert bool
}

// FromLogEntry parses the final certificate, or the precertificate for
// precert entries (whose Certificate field only holds the TBSCertificate).
func FromLogEntry(e *sunlight.LogEntry) (*Cert, error) {
	if e.IsPrecert {
		return Parse(e.PreCertificate, true)
	}
	return Parse(e.Certificate, false)
}

func Parse(der []byte, isPrecert bool) (*Cert, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing certificate: %w", err)
	}
	sum := sha256.Sum256(der)
	return &Cert{
		SHA256:    hex.EncodeToString(sum[:]),
		Serial:    c.SerialNumber.Text(16),
		Issuer:    c.Issuer.String(),
		NotBefore: c.NotBefore.UTC(),
		NotAfter:  c.NotAfter.UTC(),
		DNSNames:  normalizeNames(c.DNSNames),
		IsPrecert: isPrecert,
	}, nil
}

func normalizeNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
