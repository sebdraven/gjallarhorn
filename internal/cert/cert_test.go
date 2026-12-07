package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/sunlight"
)

var (
	notBefore = time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("UTC+1", 3600))
	notAfter  = time.Date(2026, 4, 2, 3, 4, 5, 0, time.UTC)
	poisonOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
)

func makeDER(t *testing.T, precert bool, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabc123),
		Subject:      pkix.Name{CommonName: "Test CA", Organization: []string{"Gjallarhorn"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     names,
	}
	if precert {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: poisonOID, Critical: true, Value: asn1.NullBytes}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestFinalCertificate(t *testing.T) {
	der := makeDER(t, false, "Example.COM.", "www.example.com", "example.com", "*.Example.com")
	c, err := FromLogEntry(&sunlight.LogEntry{Certificate: der})
	if err != nil {
		t.Fatal(err)
	}
	if c.SHA256 != hexSHA256(der) || len(c.SHA256) != 64 {
		t.Errorf("SHA256 = %q", c.SHA256)
	}
	if c.Serial != "abc123" {
		t.Errorf("Serial = %q", c.Serial)
	}
	if !strings.Contains(c.Issuer, "CN=Test CA") {
		t.Errorf("Issuer = %q", c.Issuer)
	}
	if !c.NotBefore.Equal(notBefore) || c.NotBefore.Location() != time.UTC {
		t.Errorf("NotBefore = %v", c.NotBefore)
	}
	if !c.NotAfter.Equal(notAfter) || c.NotAfter.Location() != time.UTC {
		t.Errorf("NotAfter = %v", c.NotAfter)
	}
	if want := []string{"*.example.com", "example.com", "www.example.com"}; !slices.Equal(c.DNSNames, want) {
		t.Errorf("DNSNames = %v, want %v", c.DNSNames, want)
	}
	if c.IsPrecert {
		t.Error("IsPrecert = true")
	}
}

func TestPrecertificate(t *testing.T) {
	der := makeDER(t, true, "pre.example.com")
	e := &sunlight.LogEntry{
		IsPrecert:      true,
		Certificate:    []byte("only a TBSCertificate, not parseable as a certificate"),
		PreCertificate: der,
	}
	c, err := FromLogEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsPrecert {
		t.Error("IsPrecert = false")
	}
	if c.SHA256 != hexSHA256(der) {
		t.Errorf("SHA256 is not computed over PreCertificate")
	}
	if !slices.Equal(c.DNSNames, []string{"pre.example.com"}) {
		t.Errorf("DNSNames = %v", c.DNSNames)
	}
}

func TestUnparseableDER(t *testing.T) {
	if _, err := Parse([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, false); err == nil {
		t.Error("Parse accepted garbage")
	}
	if _, err := FromLogEntry(&sunlight.LogEntry{IsPrecert: true, PreCertificate: []byte("junk")}); err == nil {
		t.Error("FromLogEntry accepted a garbage precertificate")
	}
}
