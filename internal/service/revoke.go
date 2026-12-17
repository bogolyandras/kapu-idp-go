package service

import (
	"context"
	"errors"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"kapu-idp-go/internal/store"
)

// RevokeToken implements RFC 7009 for client c. Revoking a refresh token ends
// its whole family. Access tokens are short-lived signed JWTs with no server
// state, so they are left to expire. Tokens that are unknown or belong to
// another client are ignored without a signal: the endpoint answers 200 either
// way, so it cannot be used to probe for valid tokens.
func (s *Service) RevokeToken(ctx context.Context, c store.Client, token string) error {
	if token == "" {
		return oauthErr("invalid_request", "token is required")
	}
	return s.st.RevokeRefreshByToken(ctx, token, c.ID)
}

// Introspect implements RFC 7662 for client c, which must be confidential (a
// resource server is a confidential client). It returns {"active": false} for
// anything that is not a currently valid token. A refresh token can only be
// introspected by the client it was issued to.
func (s *Service) Introspect(ctx context.Context, c store.Client, token string) (map[string]any, error) {
	if c.Public() {
		return nil, oauthErr("invalid_client", "client authentication failed")
	}
	if token == "" {
		return nil, oauthErr("invalid_request", "token is required")
	}
	inactive := map[string]any{"active": false}

	if strings.Count(token, ".") == 2 { // a JWT: access tokens, never refresh tokens (opaque)
		claims, err := s.verifyJWT(ctx, token, "")
		if err != nil {
			return inactive, nil
		}
		ac := accessClaims(claims)
		// The token only counts while its client and user still exist.
		if _, err := s.st.ClientByID(ctx, ac.ClientID); err != nil {
			return inactive, ignoreNotFound(err)
		}
		if ac.Subject != "" {
			if _, err := s.st.UserByID(ctx, ac.Subject); err != nil {
				return inactive, ignoreNotFound(err)
			}
		}
		out := map[string]any{"active": true, "token_type": "Bearer", "client_id": ac.ClientID,
			"scope": strings.Join(ac.Scopes, " ")}
		for _, k := range []string{"iss", "aud", "exp", "iat", "jti"} {
			if v, ok := claims[k]; ok {
				out[k] = v
			}
		}
		if ac.Subject != "" {
			out["sub"] = ac.Subject
		}
		return out, nil
	}

	rt, issued, expires, err := s.st.ActiveRefreshToken(ctx, token)
	if err != nil || rt.ClientID != c.ID {
		return inactive, ignoreNotFound(err)
	}
	return map[string]any{
		"active": true, "token_type": "refresh_token", "client_id": rt.ClientID, "sub": rt.UserID,
		"scope": rt.Scope, "iss": s.issuer, "iat": issued.Unix(), "exp": expires.Unix(),
	}, nil
}

// ignoreNotFound turns "no such row" into success: the caller already answers
// inactive. Real errors are passed on.
func ignoreNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// IDTokenHint is what RP-initiated logout learns from an id_token_hint.
type IDTokenHint struct {
	ClientID string
	Subject  string
}

// VerifyIDTokenHint checks an ID token this IdP issued (OIDC RP-Initiated
// Logout 1.0 section 2): our signature (ES256 only) and issuer. It may be
// expired, since logout is often requested long after sign-in, and the check
// excludes access tokens, which carry another JOSE type. Anything wrong is
// ErrInvalidToken.
func (s *Service) VerifyIDTokenHint(ctx context.Context, raw string) (IDTokenHint, error) {
	var claims jwt.MapClaims
	tok, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("no kid")
		}
		return s.publicKey(ctx, kid)
	}, jwt.WithValidMethods([]string{SigningAlg}), jwt.WithIssuer(s.issuer), jwt.WithoutClaimsValidation())
	if err != nil || !tok.Valid || tok.Header["typ"] != "JWT" {
		return IDTokenHint{}, ErrInvalidToken
	}
	// aud is the client ID (a string) in ID tokens.
	aud, _ := claims["aud"].(string)
	sub, _ := claims["sub"].(string)
	if aud == "" || sub == "" {
		return IDTokenHint{}, ErrInvalidToken
	}
	return IDTokenHint{ClientID: aud, Subject: sub}, nil
}
