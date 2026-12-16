package service

import (
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	maxUsernameLen = 64
	minPasswordLen = 12
	maxPasswordLen = 256
)

var (
	usernameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`)
	identifierRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func validateUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return invalid("username must be 3-64 characters: letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	return nil
}

func validateEmail(e string) error {
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || len(e) > 254 {
		return invalid("invalid email address")
	}
	return nil
}

func validatePassword(p string) error {
	if len(p) < minPasswordLen {
		return invalid("password must be at least %d characters", minPasswordLen)
	}
	if len(p) > maxPasswordLen {
		return invalid("password must be at most %d bytes", maxPasswordLen)
	}
	return nil
}

func validateIdentifier(what, v string) error {
	if !identifierRE.MatchString(v) {
		return invalid("%s must be 1-64 characters: letters, digits, '.', '_' or '-', starting with a letter or digit", what)
	}
	return nil
}

// validateRedirectURIs requires at least one absolute https URI (plain http
// only for loopback, for local development and native apps), without
// fragment, userinfo or wildcards. URIs are later compared by exact string match.
func validateRedirectURIs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, invalid("at least one redirect URI is required")
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		if err := validateRedirectURI(raw); err != nil {
			return nil, err
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	return out, nil
}

func validateRedirectURI(raw string) error {
	if len(raw) > 2048 || strings.ContainsAny(raw, "*# \t\r\n\\") {
		return invalid("invalid redirect URI %q: must not contain wildcards, fragments, whitespace or backslashes", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return invalid("invalid redirect URI %q: must be an absolute URL", raw)
	}
	if u.User != nil {
		return invalid("invalid redirect URI %q: must not contain credentials", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
		default:
			return invalid("invalid redirect URI %q: http is only allowed for localhost", raw)
		}
	default:
		return invalid("invalid redirect URI %q: scheme must be https", raw)
	}
	return nil
}

// Scopes a client may be allowed to request. The admin scopes protect the
// admin API: admin:config (clients, resources; for automation such as
// Terraform, confidential clients only) and admin:users (users and their
// assignments; for the admin web app, which may be a public client).
const (
	scopeAdminConfig = "admin:config"
	scopeAdminUsers  = "admin:users"
)

var knownScopes = map[string]bool{
	"openid": true, "profile": true, "email": true, "offline_access": true,
	scopeAdminConfig: true, scopeAdminUsers: true,
}

// validateScopes checks scopes against the known set. openid is required
// unless the client only ever gets admin:config through client_credentials,
// which has no user and so no ID token.
func validateScopes(in []string, confidential bool) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !knownScopes[s] {
			return nil, invalid("unknown scope %q (allowed: openid, profile, email, offline_access, admin:config, admin:users)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if seen[scopeAdminConfig] && !confidential {
		return nil, invalid("scope %s requires a confidential client", scopeAdminConfig)
	}
	machineOnly := machineOnly(out)
	if !seen["openid"] && !machineOnly {
		return nil, invalid("scopes must include openid")
	}
	sort.Strings(out)
	return out, nil
}

// machineOnly reports whether scopes are exactly admin:config: a client that
// only uses client_credentials, with no user, ID token or redirect.
func machineOnly(scopes []string) bool {
	return len(scopes) == 1 && scopes[0] == scopeAdminConfig
}
