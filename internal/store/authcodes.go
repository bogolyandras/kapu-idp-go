package store

import (
	"context"
	"time"

	"kapu-idp-go/internal/crypto"
)

// AuthCodeTTL is how long an authorization code can be redeemed.
const AuthCodeTTL = 60 * time.Second

// AuthCode is what an authorization code is bound to. The PKCE method is
// always S256, so only the challenge is stored.
type AuthCode struct {
	ClientID      string
	UserID        string
	RedirectURI   string
	Scope         string // space-separated
	CodeChallenge string
	Nonce         string
	AuthTime      time.Time
}

// CreateAuthCode stores c and returns the opaque, single-use code. Only its
// hash is stored.
func (s *Store) CreateAuthCode(ctx context.Context, c AuthCode) (string, error) {
	code, err := crypto.RandomToken(32)
	if err != nil {
		return "", err
	}
	exp := time.Now().UTC().Add(AuthCodeTTL)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, nonce, auth_time, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		crypto.HashToken(code), c.ClientID, c.UserID, c.RedirectURI, c.Scope, c.CodeChallenge, c.Nonce,
		c.AuthTime.Unix(), exp.Unix())
	if err != nil {
		return "", err
	}
	return code, nil
}
