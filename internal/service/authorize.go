package service

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"kapu-idp-go/internal/store"
)

var (
	// ErrInvalidClient means the client_id is unknown or the redirect URI is not
	// registered for it. /authorize must show an error page for it and never
	// redirect, since the redirect target is not trusted.
	ErrInvalidClient = errors.New("unknown client or redirect URI")
	// ErrInvalidScope means the requested scopes are not allowed for the client or user.
	ErrInvalidScope = errors.New("invalid scope")
)

// codeChallengeRE matches a PKCE S256 challenge: unpadded base64url of a
// SHA-256 digest, so always 43 characters.
var codeChallengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

const maxNonceLen = 256

// AuthorizationClient returns the client if redirectURI is registered for it
// by exact string match. Unknown clients and unregistered URIs are
// indistinguishable to the caller.
func (s *Service) AuthorizationClient(ctx context.Context, clientID, redirectURI string) (store.Client, error) {
	c, err := s.st.ClientByID(ctx, clientID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Client{}, ErrInvalidClient
	}
	if err != nil {
		return store.Client{}, err
	}
	if !slices.Contains(c.RedirectURIs, redirectURI) {
		return store.Client{}, ErrInvalidClient
	}
	return c, nil
}

// ValidateCodeChallenge checks a PKCE S256 code_challenge.
func ValidateCodeChallenge(challenge string) error {
	if !codeChallengeRE.MatchString(challenge) {
		return invalid("code_challenge must be a base64url-encoded SHA-256 digest")
	}
	return nil
}

// ValidateNonce checks the length of an OIDC nonce (it is stored with the code).
func ValidateNonce(nonce string) error {
	if len(nonce) > maxNonceLen {
		return invalid("nonce must be at most %d characters", maxNonceLen)
	}
	return nil
}

// AuthorizeScopes checks the scopes requested at /authorize: openid is
// required, all must be allowed for the client, and admin:users is only
// available to admin users. Pass a nil user to check before login: the
// user-dependent rule is then skipped and must be repeated once the user is
// known. It returns the scopes de-duplicated and sorted.
func AuthorizeScopes(c store.Client, user *store.User, requested string) ([]string, error) {
	var out []string
	for sc := range strings.FieldsSeq(requested) {
		if !slices.Contains(c.Scopes, sc) {
			return nil, ErrInvalidScope
		}
		if sc == scopeAdminUsers && user != nil && !user.IsAdmin {
			return nil, ErrInvalidScope
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	if !slices.Contains(out, "openid") {
		return nil, ErrInvalidScope
	}
	slices.Sort(out)
	return out, nil
}
