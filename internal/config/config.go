// Package config loads runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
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
	// IssuerDefaulted is true when KAPU_ISSUER was not set.
	IssuerDefaulted bool
	// TrustedProxies are the addresses of reverse proxies whose
	// X-Forwarded-For header may be believed.
	TrustedProxies []netip.Prefix
	// SigningAlg is the signing algorithm of clients that do not choose one
	// (ES256 or RS256).
	SigningAlg string
}

// Load reads configuration using getenv (typically os.Getenv).
//
//	KAPU_ADDR     listen address            (default ":8080")
//	KAPU_ISSUER   public issuer URL         (default "http://localhost:8080")
//	KAPU_ADMIN_ADDR  separate listen address for the admin API (default: served on KAPU_ADDR)
//	KAPU_TRUSTED_PROXIES  comma-separated IPs/CIDRs of reverse proxies whose X-Forwarded-For is trusted (default: none)
//	KAPU_SIGNING_ALG  token signing algorithm of clients that choose none: ES256 or RS256 (default "ES256")
//	KAPU_DB_PATH  SQLite database file path (default "kapu.db")
func Load(getenv func(string) string) (Config, error) {
	c := Config{
		Addr:       valueOr(getenv("KAPU_ADDR"), ":8080"),
		Issuer:     valueOr(getenv("KAPU_ISSUER"), "http://localhost:8080"),
		DBPath:     valueOr(getenv("KAPU_DB_PATH"), "kapu.db"),
		AdminAddr:  getenv("KAPU_ADMIN_ADDR"),
		SigningAlg: valueOr(getenv("KAPU_SIGNING_ALG"), "ES256"),

		IssuerDefaulted: getenv("KAPU_ISSUER") == "",
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	var err error
	if c.TrustedProxies, err = parseProxies(getenv("KAPU_TRUSTED_PROXIES")); err != nil {
		return Config{}, fmt.Errorf("KAPU_TRUSTED_PROXIES: %w", err)
	}
	return c, nil
}

// parseProxies reads a comma-separated list of IP addresses and CIDR ranges.
func parseProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, aerr := netip.ParseAddr(item)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not an IP address or CIDR range", item)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q would trust every address", item)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (c Config) validate() error {
	if c.SigningAlg != "ES256" && c.SigningAlg != "RS256" {
		return fmt.Errorf("KAPU_SIGNING_ALG must be ES256 or RS256, got %q", c.SigningAlg)
	}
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
