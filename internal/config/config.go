package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultHTTPAddr       = ":8080"
	DefaultLogListURL     = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
	DefaultLogListRefresh = 6 * time.Hour
	DefaultConcurrency    = 4
)

type Config struct {
	PGDSN          string
	HTTPAddr       string
	Token          string
	LogListURL     string
	LogListRefresh time.Duration
	Contact        string
	Concurrency    int
	LogLevel       slog.Level
}

// Load reads the configuration through lookup, normally os.LookupEnv.
func Load(lookup func(string) (string, bool)) (*Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}

	c := &Config{
		PGDSN:          get("GJALLARHORN_PG_DSN", ""),
		HTTPAddr:       get("GJALLARHORN_HTTP_ADDR", DefaultHTTPAddr),
		Token:          get("GJALLARHORN_TOKEN", ""),
		LogListURL:     get("GJALLARHORN_LOG_LIST_URL", DefaultLogListURL),
		LogListRefresh: DefaultLogListRefresh,
		Contact:        get("GJALLARHORN_CONTACT", ""),
		Concurrency:    DefaultConcurrency,
		LogLevel:       slog.LevelInfo,
	}

	var errs []error
	if c.PGDSN == "" {
		errs = append(errs, errors.New("GJALLARHORN_PG_DSN is required"))
	}
	if c.Token == "" {
		errs = append(errs, errors.New("GJALLARHORN_TOKEN is required"))
	}
	if err := validateContact(c.Contact); err != nil {
		errs = append(errs, fmt.Errorf("GJALLARHORN_CONTACT: %w", err))
	}
	if u, err := url.Parse(c.LogListURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("GJALLARHORN_LOG_LIST_URL: invalid URL %q", c.LogListURL))
	}
	if v := get("GJALLARHORN_LOG_LIST_REFRESH", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("GJALLARHORN_LOG_LIST_REFRESH: invalid duration %q", v))
		} else {
			c.LogListRefresh = d
		}
	}
	if v := get("GJALLARHORN_CONCURRENCY", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			errs = append(errs, fmt.Errorf("GJALLARHORN_CONCURRENCY: invalid positive integer %q", v))
		} else {
			c.Concurrency = n
		}
	}

	if v := get("GJALLARHORN_LOG_LEVEL", ""); v != "" {
		l, err := parseLogLevel(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("GJALLARHORN_LOG_LEVEL: %w", err))
		} else {
			c.LogLevel = l
		}
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c, nil
}

// UserAgent formats the contact the way the sunlight client expects it.
func (c *Config) UserAgent(version string) string {
	contact := c.Contact
	if strings.HasPrefix(contact, "https://") {
		contact = "+" + contact
	}
	return fmt.Sprintf("gjallarhorn/%s (%s)", version, contact)
}

func parseLogLevel(v string) (slog.Level, error) {
	switch strings.ToLower(v) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("invalid level %q (debug, info, warn or error)", v)
}

func validateContact(contact string) error {
	if contact == "" {
		return errors.New("required (e-mail address or https URL)")
	}
	if strings.HasPrefix(contact, "https://") {
		u, err := url.Parse(contact)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid URL %q", contact)
		}
		return nil
	}
	addr, err := mail.ParseAddress(contact)
	if err != nil || addr.Address != contact {
		return fmt.Errorf("%q is neither a bare e-mail address nor an https URL", contact)
	}
	return nil
}
