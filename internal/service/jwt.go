package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

// ErrInvalidToken is the only failure VerifyAccessToken reports, whatever was
// wrong with the token.
var ErrInvalidToken = errors.New("invalid access token")

// accessTokenType is the JOSE "typ" of access tokens (RFC 9068). ID tokens have
// no such type, so one cannot be replayed as the other.
const accessTokenType = "at+jwt"

// clockSkew is the leeway allowed when checking exp and iat.
const clockSkew = 30 * time.Second

// sign signs claims with the active key of algorithm alg.
func (s *Service) sign(ctx context.Context, alg, typ string, claims jwt.MapClaims) (string, error) {
	k, err := s.activeKey(ctx, alg)
	if err != nil {
		return "", err
	}
	method := jwt.SigningMethod(jwt.SigningMethodES256)
	if alg == AlgRS256 {
		method = jwt.SigningMethodRS256
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = k.kid
	tok.Header["typ"] = typ
	return tok.SignedString(k.priv)
}

// mintAccessToken signs an access token. userID is empty for machine tokens,
// which carry client_id only. aud is derived from the scopes (see tokenAudience).
func (s *Service) mintAccessToken(ctx context.Context, userID, clientID, scope string) (string, error) {
	aud, err := s.tokenAudience(ctx, strings.Fields(scope))
	if err != nil {
		return "", err
	}
	alg, err := s.clientAlg(ctx, clientID)
	if err != nil {
		return "", err
	}
	jti, err := crypto.RandomToken(16)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss":       s.issuer,
		"aud":       aud,
		"client_id": clientID,
		"scope":     scope,
		"iat":       now.Unix(),
		"exp":       now.Add(AccessTokenTTL).Unix(),
		"jti":       jti,
	}
	if userID != "" {
		claims["sub"] = userID
	}
	return s.sign(ctx, alg, accessTokenType, claims)
}

// mintIDToken signs an ID token for clientID. nonce is empty when there was none
// (refresh responses). scope is the granted scope string; it decides whether the
// groups claim is released.
func (s *Service) mintIDToken(ctx context.Context, userID, clientID string, authTime time.Time, nonce, scope string) (string, error) {
	groups, err := s.userGroups(ctx, userID, strings.Fields(scope))
	if err != nil {
		return "", err
	}
	alg, err := s.clientAlg(ctx, clientID)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss":       s.issuer,
		"sub":       userID,
		"aud":       clientID,
		"iat":       now.Unix(),
		"exp":       now.Add(AccessTokenTTL).Unix(),
		"auth_time": authTime.Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if len(groups) > 0 {
		claims["groups"] = groups
	}
	return s.sign(ctx, alg, "JWT", claims)
}

// AccessClaims are the verified claims of an access token.
type AccessClaims struct {
	Subject  string // empty for machine tokens
	ClientID string
	Scopes   []string
}

// VerifyAccessToken verifies an access token for this IdP itself (/userinfo):
// its audience must include the issuer.
func (s *Service) VerifyAccessToken(ctx context.Context, raw string) (AccessClaims, error) {
	return s.VerifyAccessTokenFor(ctx, raw, s.issuer)
}

// VerifyAccessTokenFor checks the signature (against our own keys),
// the type, issuer, audience and expiry of an access token issued by this IdP.
// audience is the one the caller is a resource server for; the token's aud
// may list others too.
func (s *Service) VerifyAccessTokenFor(ctx context.Context, raw, audience string) (AccessClaims, error) {
	claims, err := s.verifyJWT(ctx, raw, audience)
	if err != nil {
		return AccessClaims{}, err
	}
	return accessClaims(claims), nil
}

// keyFunc selects the verification key by kid and requires the token's alg
// header to be the algorithm of that key. The header alone never decides, which
// blocks algorithm confusion (an ES256 token against an RSA key and the like).
func (s *Service) keyFunc(ctx context.Context) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("no kid")
		}
		pub, alg, err := s.verificationKey(ctx, kid)
		if err != nil {
			return nil, err
		}
		if t.Method.Alg() != alg {
			return nil, errors.New("token algorithm does not match its key")
		}
		return pub, nil
	}
}

// verifyJWT does the checks above. An empty audience skips the audience check,
// for introspection, where the caller is not the token's resource server.
func (s *Service) verifyJWT(ctx context.Context, raw, audience string) (jwt.MapClaims, error) {
	var claims jwt.MapClaims
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(SupportedAlgs),
		jwt.WithIssuer(s.issuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
	}
	if audience != "" {
		opts = append(opts, jwt.WithAudience(audience))
	}
	tok, err := jwt.ParseWithClaims(raw, &claims, s.keyFunc(ctx), opts...)
	if err != nil || !tok.Valid || tok.Header["typ"] != accessTokenType {
		return nil, ErrInvalidToken
	}
	if id, _ := claims["client_id"].(string); id == "" {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

func accessClaims(claims jwt.MapClaims) AccessClaims {
	clientID, _ := claims["client_id"].(string)
	sub, _ := claims["sub"].(string)
	scope, _ := claims["scope"].(string)
	return AccessClaims{Subject: sub, ClientID: clientID, Scopes: strings.Fields(scope)}
}

// UserInfo is the user behind a verified access token, plus the token's client
// and scopes so the caller can release only the claims the scopes allow.
type UserInfo struct {
	User     store.User
	ClientID string
	Scopes   []string
	Groups   []string // for the groups claim; empty unless the scopes release it
}

// UserInfo resolves an access token to its user. Machine tokens, tokens without
// the openid scope and tokens of deleted users are all ErrInvalidToken.
func (s *Service) UserInfo(ctx context.Context, raw string) (UserInfo, error) {
	c, err := s.VerifyAccessToken(ctx, raw)
	if err != nil {
		return UserInfo{}, err
	}
	if c.Subject == "" || !slices.Contains(c.Scopes, "openid") {
		return UserInfo{}, ErrInvalidToken
	}
	u, err := s.st.UserByID(ctx, c.Subject)
	if errors.Is(err, store.ErrNotFound) {
		return UserInfo{}, ErrInvalidToken
	}
	if err != nil {
		return UserInfo{}, fmt.Errorf("userinfo: %w", err)
	}
	groups, err := s.userGroups(ctx, u.ID, c.Scopes)
	if err != nil {
		return UserInfo{}, fmt.Errorf("userinfo groups: %w", err)
	}
	return UserInfo{User: u, ClientID: c.ClientID, Scopes: c.Scopes, Groups: groups}, nil
}
