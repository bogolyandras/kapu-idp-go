package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"kapu-idp-go/internal/crypto"
)

// ErrCodeReused means an authorization code that was already redeemed was
// presented again. The refresh tokens issued from it have been revoked.
var ErrCodeReused = errors.New("store: authorization code already used")

// ConsumeAuthCode atomically marks code as used and returns what it is bound
// to. A code bound to another client, unknown or expired gives ErrNotFound; a
// code of this client that was already used gives ErrCodeReused, after
// revoking the refresh tokens that came from it (RFC 6749 section 4.1.2).
func (s *Store) ConsumeAuthCode(ctx context.Context, code, clientID string) (AuthCode, error) {
	hash := crypto.HashToken(code)
	now := time.Now().UTC().Unix()
	var c AuthCode
	var authTime, exp int64
	err := s.db.QueryRowContext(ctx,
		`UPDATE auth_codes SET used_at = ?
		  WHERE code_hash = ? AND client_id = ? AND used_at IS NULL
		  RETURNING client_id, user_id, redirect_uri, scope, code_challenge, nonce, auth_time, expires_at`,
		now, hash, clientID).
		Scan(&c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope, &c.CodeChallenge, &c.Nonce, &authTime, &exp)
	if err == nil {
		if exp <= now {
			return AuthCode{}, ErrNotFound
		}
		c.AuthTime = time.Unix(authTime, 0).UTC()
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, err
	}
	var used bool
	err = s.db.QueryRowContext(ctx,
		`SELECT 1 FROM auth_codes WHERE code_hash = ? AND client_id = ? AND used_at IS NOT NULL`, hash, clientID).Scan(&used)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, ErrNotFound
	}
	if err != nil {
		return AuthCode{}, err
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL`, now, hash); err != nil {
		return AuthCode{}, err
	}
	return AuthCode{}, ErrCodeReused
}
