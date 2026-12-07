package store

import (
	"time"

	"github.com/sebdraven/gjallarhorn/internal/cert"
)

type WatchEntry struct {
	FQDN    string    `json:"fqdn"`
	Source  string    `json:"source"`
	AddedAt time.Time `json:"added_at"`
}

// Sighting is a watched certificate seen at one position of one log.
type Sighting struct {
	Cert         *cert.Cert
	LogID        string
	LeafIndex    int64
	LogTimestamp time.Time
	Hits         []string // watched FQDNs covered by the certificate
}

type Progress struct {
	LogID          string
	URL            string
	NextIndex      int64
	CheckpointSize int64
}

type CertQuery struct {
	Domain            string
	IncludeSubdomains bool
	Since             *time.Time // compared with first_seen_at
	Limit             int
}

type LogSighting struct {
	LogID        string    `json:"log_id"`
	LeafIndex    int64     `json:"leaf_index"`
	LogTimestamp time.Time `json:"log_timestamp"`
}

type CertRecord struct {
	SHA256      string        `json:"sha256"`
	Serial      string        `json:"serial"`
	Issuer      string        `json:"issuer"`
	NotBefore   time.Time     `json:"not_before"`
	NotAfter    time.Time     `json:"not_after"`
	DNSNames    []string      `json:"dns_names"`
	IsPrecert   bool          `json:"is_precert"`
	FirstSeenAt time.Time     `json:"first_seen_at"`
	Logs        []LogSighting `json:"logs"`
}

type LogStatus struct {
	LogID               string     `json:"log_id"`
	URL                 string     `json:"url"`
	NextIndex           *int64     `json:"next_index"`
	LastCheckpointSize  int64      `json:"last_checkpoint_size"`
	LastCheckpointAt    *time.Time `json:"last_checkpoint_at"`
	Lag                 *int64     `json:"lag"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastError           *string    `json:"last_error"`
	LastErrorAt         *time.Time `json:"last_error_at"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
}

type Status struct {
	WatchlistSize int64       `json:"watchlist_size"`
	CertsStored   int64       `json:"certs_stored"`
	Logs          []LogStatus `json:"logs"`
}
