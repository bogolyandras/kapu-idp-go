package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

// Token lifetimes.
const (
	AccessTokenTTL  = 10 * time.Minute
	RefreshTokenTTL = 30 * 24 * time.Hour // sliding: every rotation starts a new one
)

// OAuthError is an RFC 6749 section 5.2 error response. Descriptions are
// deliberately generic: they never say which part of a credential was wrong.
type OAuthError struct {
	Code string
	Desc string
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Desc }

func oauthErr(code, desc string) *OAuthError { return &OAuthError{Code: code, Desc: desc} }

var errInvalidGrant = oauthErr("invalid_grant", "the grant is invalid, expired or already used")

// TokenResponse is the body of a successful /token response.
type TokenResponse struct {
	AccessToken  string
	IDToken      string // empty for client_credentials
	ExpiresIn    int    // seconds
	RefreshToken string
	Scope        string
}

var (
	dummySecretOnce sync.Once
	dummySecretHash string
)

// AuthenticateClient resolves and authenticates the client of a /token request.
// A confidential client must present its secret, a public one must not. Every
// failure, including an unknown client, is the same invalid_client error.
func (s *Service) AuthenticateClient(ctx context.Context, clientID, secret string) (store.Client, error) {
	fail := oauthErr("invalid_client", "client authentication failed")
	if clientID == "" {
		return store.Client{}, fail
	}
	c, err := s.st.ClientByID(ctx, clientID)
	if errors.Is(err, store.ErrNotFound) {
		// Same work as for a real client so timing does not reveal which IDs exist.
		dummySecretOnce.Do(func() { dummySecretHash = crypto.HashToken("kapu-dummy-secret") })
		subtle.ConstantTimeCompare([]byte(crypto.HashToken(secret)), []byte(dummySecretHash))
		return store.Client{}, fail
	}
	if err != nil {
		return store.Client{}, err
	}
	if c.Public() {
		if secret != "" {
			return store.Client{}, fail
		}
		return c, nil
	}
	if subtle.ConstantTimeCompare([]byte(crypto.HashToken(secret)), []byte(c.SecretHash)) != 1 {
		return store.Client{}, fail
	}
	return c, nil
}

// requireGrant fails with unauthorized_client if the client may not use grant.
func requireGrant(c store.Client, grant string) error {
	if !c.HasGrant(grant) {
		return oauthErr("unauthorized_client", "the client may not use this grant type")
	}
	return nil
}

// verifierRE is the RFC 7636 code_verifier syntax.
var verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// ExchangeCode redeems an authorization code (RFC 6749 section 4.1.3) for
// tokens, after checking the redirect URI and the PKCE verifier.
func (s *Service) ExchangeCode(ctx context.Context, c store.Client, code, redirectURI, verifier string) (TokenResponse, error) {
	if err := requireGrant(c, GrantAuthorizationCode); err != nil {
		return TokenResponse{}, err
	}
	if code == "" || redirectURI == "" {
		return TokenResponse{}, oauthErr("invalid_request", "code and redirect_uri are required")
	}
	if !verifierRE.MatchString(verifier) {
		return TokenResponse{}, oauthErr("invalid_request", "code_verifier is missing or malformed")
	}
	ac, err := s.st.ConsumeAuthCode(ctx, code, c.ID)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrCodeReused) {
		return TokenResponse{}, errInvalidGrant
	}
	if err != nil {
		return TokenResponse{}, err
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if ac.RedirectURI != redirectURI || subtle.ConstantTimeCompare([]byte(want), []byte(ac.CodeChallenge)) != 1 {
		return TokenResponse{}, errInvalidGrant
	}

	resp := TokenResponse{ExpiresIn: int(AccessTokenTTL / time.Second), Scope: ac.Scope}
	if resp.AccessToken, err = s.mintAccessToken(ctx, ac.UserID, c.ID, ac.Scope); err != nil {
		return TokenResponse{}, err
	}
	if resp.IDToken, err = s.mintIDToken(ctx, ac.UserID, c.ID, ac.AuthTime, ac.Nonce, ac.Scope); err != nil {
		return TokenResponse{}, err
	}
	if c.HasGrant(GrantRefreshToken) && slices.Contains(strings.Fields(ac.Scope), "offline_access") {
		resp.RefreshToken, err = s.st.CreateRefreshToken(ctx, store.RefreshToken{
			ClientID: c.ID, UserID: ac.UserID, Scope: ac.Scope, AuthTime: ac.AuthTime,
		}, crypto.HashToken(code), RefreshTokenTTL)
		if err != nil {
			return TokenResponse{}, err
		}
	}
	return resp, nil
}

// Refresh rotates a refresh token (RFC 6749 section 6): the old token stops
// working and a new one is returned. Presenting a rotated token again revokes
// the whole family. scope, if given, narrows the new access token.
func (s *Service) Refresh(ctx context.Context, c store.Client, token, scope string) (TokenResponse, error) {
	if err := requireGrant(c, GrantRefreshToken); err != nil {
		return TokenResponse{}, err
	}
	if token == "" {
		return TokenResponse{}, oauthErr("invalid_request", "refresh_token is required")
	}
	// A scope the grant does not cover is rejected before rotating, so a typo
	// does not burn the token.
	var out []string
	rt, next, err := s.st.RotateRefreshToken(ctx, token, c.ID, RefreshTokenTTL, func(rt store.RefreshToken) error {
		out = strings.Fields(rt.Scope)
		if scope == "" {
			return nil
		}
		out = strings.Fields(scope)
		for _, sc := range out {
			if !slices.Contains(strings.Fields(rt.Scope), sc) {
				return oauthErr("invalid_scope", "the requested scope exceeds the original grant")
			}
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrTokenReused) {
		if errors.Is(err, store.ErrTokenReused) {
			log.Printf("refresh token reuse detected for client %q: family revoked", c.ID)
		}
		return TokenResponse{}, errInvalidGrant
	}
	if err != nil {
		return TokenResponse{}, err
	}
	granted := strings.Fields(rt.Scope)
	// The client may have lost a scope since the token was issued.
	for _, sc := range granted {
		if !slices.Contains(c.Scopes, sc) {
			_ = s.st.RevokeRefreshFamily(ctx, rt.FamilyID)
			return TokenResponse{}, errInvalidGrant
		}
	}
	// The user may have lost admin rights or a role since the token was issued.
	u, err := s.st.UserByID(ctx, rt.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return TokenResponse{}, errInvalidGrant
	}
	if err != nil {
		return TokenResponse{}, err
	}
	if ok, err := s.userMayHold(ctx, u, granted); err != nil {
		return TokenResponse{}, err
	} else if !ok {
		_ = s.st.RevokeRefreshFamily(ctx, rt.FamilyID)
		return TokenResponse{}, errInvalidGrant
	}
	resp := TokenResponse{ExpiresIn: int(AccessTokenTTL / time.Second), RefreshToken: next, Scope: strings.Join(out, " ")}
	if resp.AccessToken, err = s.mintAccessToken(ctx, rt.UserID, c.ID, resp.Scope); err != nil {
		return TokenResponse{}, err
	}
	if slices.Contains(out, "openid") {
		if resp.IDToken, err = s.mintIDToken(ctx, rt.UserID, c.ID, rt.AuthTime, "", resp.Scope); err != nil {
			return TokenResponse{}, err
		}
	}
	return resp, nil
}

// ClientCredentials issues an access token to a confidential client acting on
// its own behalf (RFC 6749 section 4.4): no user, no refresh token, no ID token.
// It may grant admin:config and the resource scopes the client lists; the OIDC
// scopes and admin:users need a user. A token is for one resource, so a request
// that spans two is invalid_scope, and a client that lists scopes of several
// resources must say which one it wants.
func (s *Service) ClientCredentials(ctx context.Context, c store.Client, scope string) (TokenResponse, error) {
	if err := requireGrant(c, GrantClientCredentials); err != nil {
		return TokenResponse{}, err
	}
	if c.Public() { // cannot happen for a validated client; keep the invariant here too
		return TokenResponse{}, oauthErr("unauthorized_client", "the client may not use this grant type")
	}
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return TokenResponse{}, err
	}
	var allowed []string
	for _, sc := range c.Scopes {
		if _, ok := s.scopeAudience(owners, sc); ok && sc != scopeAdminUsers {
			allowed = append(allowed, sc)
		}
	}
	granted := allowed
	if scope != "" {
		granted = nil
		for sc := range strings.FieldsSeq(scope) {
			if !slices.Contains(allowed, sc) {
				return TokenResponse{}, oauthErr("invalid_scope", "the requested scope is not allowed for this client")
			}
			if !slices.Contains(granted, sc) {
				granted = append(granted, sc)
			}
		}
	}
	if len(granted) == 0 {
		return TokenResponse{}, oauthErr("invalid_scope", "no scope is available for this client")
	}
	var audiences []string
	for _, sc := range granted {
		a, _ := s.scopeAudience(owners, sc)
		if !slices.Contains(audiences, a) {
			audiences = append(audiences, a)
		}
	}
	if len(audiences) > 1 {
		if scope == "" {
			return TokenResponse{}, oauthErr("invalid_scope", "the client has scopes of several resources; request the scope of one")
		}
		return TokenResponse{}, oauthErr("invalid_scope", "the requested scopes belong to more than one resource")
	}
	slices.Sort(granted)
	tok, err := s.mintAccessToken(ctx, "", c.ID, strings.Join(granted, " "))
	if err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{AccessToken: tok, ExpiresIn: int(AccessTokenTTL / time.Second), Scope: strings.Join(granted, " ")}, nil
}

// OAuthErr builds an OAuthError for callers outside this package.
func OAuthErr(code, desc string) *OAuthError { return oauthErr(code, desc) }
