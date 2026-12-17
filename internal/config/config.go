// Package config loads runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Config holds the runtime configuration.
type Config struct {
	// Addr is the listen address, e.g. ":8080".
	Addr string
	// Issuer is the public base URL of this IdP (the OIDC "iss" value),
	// without a trailing slash, e.g. "https://id.example.com".
	Issuer string
	// AdminAddr, if set, is a separate listen address for the admin API, which
	// is then not served on Addr. Empty: the admin API shares Addr.
	AdminAddr string
	// DBPath is the SQLite database file.
	DBPath string
}

// Load reads configuration using getenv (typically os.Getenv).
//
//	KAPU_ADDR     listen address            (default ":8080")
//	KAPU_ISSUER   public issuer URL         (default "http://localhost:8080")
//	KAPU_ADMIN_ADDR  separate listen address for the admin API (default: served on KAPU_ADDR)
//	KAPU_DB_PATH  SQLite database file path (default "kapu.db")
func Load(getenv func(string) string) (Config, error) {
	c := Config{
		Addr:      valueOr(getenv("KAPU_ADDR"), ":8080"),
		Issuer:    valueOr(getenv("KAPU_ISSUER"), "http://localhost:8080"),
		DBPath:    valueOr(getenv("KAPU_DB_PATH"), "kapu.db"),
		AdminAddr: getenv("KAPU_ADMIN_ADDR"),
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) validate() error {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return fmt.Errorf("KAPU_ISSUER: %w", err)
	}
	if u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("KAPU_ISSUER must be an absolute http(s) URL")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("KAPU_ISSUER must not contain a query or fragment")
	}
	// Plain http is only acceptable for local development.
	if u.Scheme == "http" {
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
		default:
			return errors.New("KAPU_ISSUER must use https unless it points at localhost")
		}
	}
	return nil
}

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
