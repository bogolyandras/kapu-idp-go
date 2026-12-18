package service

import (
	"net/mail"
	"net/url"
	"regexp"
	"slices"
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
	// scopeGroups is the standard scope that releases the `groups` claim.
	scopeGroups = "groups"
)

var knownScopes = map[string]bool{
	"openid": true, "profile": true, "email": true, "offline_access": true, scopeGroups: true,
	scopeAdminConfig: true, scopeAdminUsers: true,
}

// validateScopes checks scopes against the built-in set and the scopes defined
// by resources. Whether openid is
// required depends on the grants and is checked by validateGrants.
func validateScopes(in []string, confidential bool, isResourceScope func(string) bool) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !knownScopes[s] && !isResourceScope(s) {
			return nil, invalid("unknown scope %q (allowed: openid, profile, email, groups, offline_access, admin:config, admin:users, or a scope defined by a resource)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if seen[scopeAdminConfig] && !confidential {
		return nil, invalid("scope %s requires a confidential client", scopeAdminConfig)
	}
	sort.Strings(out)
	return out, nil
}

// machineOnly reports whether every scope is one client_credentials can issue
// (admin:config or a resource scope): a client that only uses that grant, with
// no user, ID token or redirect.
func machineOnly(scopes []string, isMachineScope func(string) bool) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, sc := range scopes {
		if !isMachineScope(sc) {
			return false
		}
	}
	return true
}

// Grant types a client may be allowed to use at /token.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
)

// defaultGrants is what a client gets when none are given: machine-only
// clients use client_credentials, everything else the authorization code flow
// (plus refresh tokens when it may ask for offline_access).
func defaultGrants(scopes []string, isMachineScope func(string) bool) []string {
	if machineOnly(scopes, isMachineScope) {
		return []string{GrantClientCredentials}
	}
	g := []string{GrantAuthorizationCode}
	if slices.Contains(scopes, "offline_access") {
		g = append(g, GrantRefreshToken)
	}
	return g
}

// validateGrants checks and normalises grant types against the scopes and the
// client type. client_credentials needs a secret and at least one machine scope
// (admin:config or a resource scope; there is no user to consent to anything
// else); authorization_code needs openid and redirect URIs; refresh_token only
// makes sense with authorization_code.
func validateGrants(in, scopes []string, confidential bool, isMachineScope func(string) bool) ([]string, error) {
	if len(in) == 0 {
		in = defaultGrants(scopes, isMachineScope)
	}
	seen := map[string]bool{}
	var out []string
	for _, g := range in {
		switch g {
		case GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials:
		default:
			return nil, invalid("unknown grant type %q (allowed: authorization_code, refresh_token, client_credentials)", g)
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	if seen[GrantClientCredentials] {
		if !confidential {
			return nil, invalid("grant client_credentials requires a confidential client")
		}
		if !slices.ContainsFunc(scopes, isMachineScope) {
			return nil, invalid("grant client_credentials requires %s or a scope defined by a resource", scopeAdminConfig)
		}
	}
	if seen[GrantAuthorizationCode] && !slices.Contains(scopes, "openid") {
		return nil, invalid("scopes must include openid for the authorization_code grant")
	}
	if seen[GrantRefreshToken] && !seen[GrantAuthorizationCode] {
		return nil, invalid("grant refresh_token requires authorization_code")
	}
	if seen[GrantRefreshToken] && !slices.Contains(scopes, "offline_access") {
		return nil, invalid("grant refresh_token requires the offline_access scope")
	}
	if !seen[GrantAuthorizationCode] && !seen[GrantClientCredentials] {
		return nil, invalid("at least one of authorization_code or client_credentials is required")
	}
	slices.Sort(out)
	return out, nil
}
