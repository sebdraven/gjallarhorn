package loglist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"
)

const sampleList = `{
  "version": "60.0",
  "log_list_timestamp": "2026-06-01T00:00:00Z",
  "operators": [
    {
      "name": "Example Operator",
      "email": ["ct@example.com"],
      "logs": [
        {
          "description": "RFC 6962 log, ignored in this lot",
          "log_id": "ID_RFC6962", "key": "KEY_RFC6962",
          "url": "https://rfc6962.example.com/", "mmd": 86400,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        }
      ],
      "tiled_logs": [
        {
          "description": "usable current",
          "log_id": "ID_USABLE", "key": "KEY_USABLE",
          "submission_url": "https://usable.example.com/2026/", "monitoring_url": "https://mon.usable.example.com/2026",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        },
        {
          "description": "qualified current",
          "log_id": "ID_QUALIFIED", "key": "KEY_QUALIFIED",
          "submission_url": "https://qualified.example.com/", "monitoring_url": "https://mon.qualified.example.com/",
          "mmd": 60,
          "state": {"qualified": {"timestamp": "2026-05-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        },
        {
          "description": "usable without interval",
          "log_id": "ID_NOINTERVAL", "key": "KEY_NOINTERVAL",
          "submission_url": "https://nointerval.example.com/", "monitoring_url": "https://mon.nointerval.example.com/",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}}
        },
        {
          "description": "usable expired",
          "log_id": "ID_EXPIRED", "key": "KEY_EXPIRED",
          "submission_url": "https://expired.example.com/", "monitoring_url": "https://mon.expired.example.com/",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2025-01-01T00:00:00Z", "end_exclusive": "2026-01-01T00:00:00Z"}
        },
        {
          "description": "usable ending exactly now",
          "log_id": "ID_ENDSNOW", "key": "KEY_ENDSNOW",
          "submission_url": "https://endsnow.example.com/", "monitoring_url": "https://mon.endsnow.example.com/",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2025-12-01T00:00:00Z", "end_exclusive": "2026-06-01T00:00:00Z"}
        },
        {
          "description": "usable future",
          "log_id": "ID_FUTURE", "key": "KEY_FUTURE",
          "submission_url": "https://future.example.com/", "monitoring_url": "https://mon.future.example.com/",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2026-05-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2027-01-01T00:00:00Z", "end_exclusive": "2028-01-01T00:00:00Z"}
        },
        {
          "description": "retired current",
          "log_id": "ID_RETIRED", "key": "KEY_RETIRED",
          "submission_url": "https://retired.example.com/", "monitoring_url": "https://mon.retired.example.com/",
          "mmd": 60,
          "state": {"retired": {"timestamp": "2026-03-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        },
        {
          "description": "readonly current",
          "log_id": "ID_READONLY", "key": "KEY_READONLY",
          "submission_url": "https://readonly.example.com/", "monitoring_url": "https://mon.readonly.example.com/",
          "mmd": 60,
          "state": {"readonly": {"timestamp": "2026-03-01T00:00:00Z", "final_tree_head": {"sha256_root_hash": "", "tree_size": 1}}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        },
        {
          "description": "pending current",
          "log_id": "ID_PENDING", "key": "KEY_PENDING",
          "submission_url": "https://pending.example.com/", "monitoring_url": "https://mon.pending.example.com/",
          "mmd": 60,
          "state": {"pending": {"timestamp": "2026-05-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        },
        {
          "description": "usable with a broken key",
          "log_id": "ID_USABLE", "key": "bm90IGEga2V5",
          "submission_url": "https://broken.example.com/", "monitoring_url": "https://mon.broken.example.com/",
          "mmd": 60,
          "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
          "temporal_interval": {"start_inclusive": "2026-01-01T00:00:00Z", "end_exclusive": "2027-01-01T00:00:00Z"}
        }
      ]
    }
  ]
}`

var sampleNames = []string{"RFC6962", "USABLE", "QUALIFIED", "NOINTERVAL", "EXPIRED", "ENDSNOW", "FUTURE", "RETIRED", "READONLY", "PENDING"}

// renderSample fills the placeholders with freshly generated keys and matching log IDs.
func renderSample(t *testing.T) (string, map[string]string) {
	t.Helper()
	ids := map[string]string{}
	var pairs []string
	for _, name := range sampleNames {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		id := base64.StdEncoding.EncodeToString(sum[:])
		ids[name] = id
		pairs = append(pairs, `"KEY_`+name+`"`, `"`+base64.StdEncoding.EncodeToString(der)+`"`, `"ID_`+name+`"`, `"`+id+`"`)
	}
	return strings.NewReplacer(pairs...).Replace(sampleList), ids
}

func TestParseFiltersByStateAndInterval(t *testing.T) {
	data, ids := renderSample(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	logs, skipped, err := Parse([]byte(data), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 {
		t.Errorf("skipped = %v, want exactly the broken-key entry", skipped)
	}

	var got []string
	for _, l := range logs {
		got = append(got, l.ID)
		if l.Kind != KindStaticCT {
			t.Errorf("%s: kind = %q", l.Description, l.Kind)
		}
		if l.PublicKey == nil {
			t.Errorf("%s: nil public key", l.Description)
		}
		if !strings.HasSuffix(l.URL, "/") {
			t.Errorf("%s: URL %q lacks trailing slash", l.Description, l.URL)
		}
	}
	want := []string{ids["USABLE"], ids["QUALIFIED"], ids["NOINTERVAL"], ids["FUTURE"]}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("kept logs = %v, want %v", got, want)
	}

	for _, l := range logs {
		if l.ID == ids["USABLE"] {
			if l.URL != "https://mon.usable.example.com/2026/" {
				t.Errorf("URL = %q", l.URL)
			}
			if l.State != "usable" || l.Operator != "Example Operator" {
				t.Errorf("state/operator = %q/%q", l.State, l.Operator)
			}
		}
	}
}

func TestParseInvalidJSON(t *testing.T) {
	if _, _, err := Parse([]byte("{"), time.Now()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFingerprintChangesWithState(t *testing.T) {
	a := Log{Kind: KindStaticCT, URL: "https://x/", Key: []byte{1}, State: "qualified"}
	b := a
	b.State = "usable"
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("fingerprint ignores state")
	}
}
