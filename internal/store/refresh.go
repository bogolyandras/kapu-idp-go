package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"kapu-idp-go/internal/crypto"
)

// ErrTokenReused means a refresh token that was already rotated was presented
// again, which suggests it was stolen. The whole token family has been revoked.
var ErrTokenReused = errors.New("store: refresh token reused")

// RefreshToken is what a refresh token is bound to.
type RefreshToken struct {
	FamilyID string
	ClientID string
	UserID   string
	Scope    string // space-separated
	AuthTime time.Time
}

// CreateRefreshToken starts a new token family and returns the opaque token.
// codeHash is crypto.HashToken of the authorization code it was issued for.
func (s *Store) CreateRefreshToken(ctx context.Context, rt RefreshToken, codeHash string, ttl time.Duration) (string, error) {
	family, err := crypto.RandomToken(16)
	if err != nil {
		return "", err
	}
	rt.FamilyID = family
	return s.insertRefreshToken(ctx, s.db, rt, codeHash, ttl)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) insertRefreshToken(ctx context.Context, db execer, rt RefreshToken, codeHash string, ttl time.Duration) (string, error) {
	token, err := crypto.RandomToken(32)
	if err != nil {
		return "", err
	}
	var code any
	if codeHash != "" {
		code = codeHash
	}
	now := time.Now().UTC()
	_, err = db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, scope, created_at, expires_at, auth_time, code_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		crypto.HashToken(token), rt.FamilyID, rt.ClientID, rt.UserID, rt.Scope,
		now.Unix(), now.Add(ttl).Unix(), rt.AuthTime.Unix(), code)
	return token, err
}

// RotateRefreshToken atomically retires token and issues its successor in the
// same family. A token that is unknown, expired, revoked or issued to another
// client gives ErrNotFound. One that was already rotated gives ErrTokenReused
// and revokes the family. check, if not nil, runs on the token's binding before
// it is retired; an error from it rolls the rotation back and is returned
// (it must not touch the database: the transaction holds the only connection).
func (s *Store) RotateRefreshToken(ctx context.Context, token, clientID string, ttl time.Duration, check func(RefreshToken) error) (RefreshToken, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RefreshToken{}, "", err
	}
	defer tx.Rollback()

	hash := crypto.HashToken(token)
	now := time.Now().UTC().Unix()
	rt := RefreshToken{ClientID: clientID}
	var authTime int64
	var code sql.NullString
	err = tx.QueryRowContext(ctx,
		`UPDATE refresh_tokens SET rotated_at = ?
		  WHERE token_hash = ? AND client_id = ? AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		  RETURNING family_id, user_id, scope, auth_time, code_hash`,
		now, hash, clientID, now).Scan(&rt.FamilyID, &rt.UserID, &rt.Scope, &authTime, &code)
	if errors.Is(err, sql.ErrNoRows) {
		var family string
		var rotated sql.NullInt64
		var revoked sql.NullInt64
		err = tx.QueryRowContext(ctx,
			`SELECT family_id, rotated_at, revoked_at FROM refresh_tokens WHERE token_hash = ? AND client_id = ?`,
			hash, clientID).Scan(&family, &rotated, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return RefreshToken{}, "", ErrNotFound
		}
		if err != nil {
			return RefreshToken{}, "", err
		}
		if rotated.Valid && !revoked.Valid {
			if _, err := tx.ExecContext(ctx,
				`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`, now, family); err != nil {
				return RefreshToken{}, "", err
			}
			if err := tx.Commit(); err != nil {
				return RefreshToken{}, "", err
			}
			return RefreshToken{}, "", ErrTokenReused
		}
		return RefreshToken{}, "", ErrNotFound
	}
	if err != nil {
		return RefreshToken{}, "", err
	}
	rt.AuthTime = time.Unix(authTime, 0).UTC()
	if check != nil {
		if err := check(rt); err != nil {
			return RefreshToken{}, "", err
		}
	}
	next, err := s.insertRefreshToken(ctx, tx, rt, code.String, ttl)
	if err != nil {
		return RefreshToken{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return RefreshToken{}, "", err
	}
	return rt, next, nil
}

// RevokeRefreshFamily revokes every token of a family.
func (s *Store) RevokeRefreshFamily(ctx context.Context, familyID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`,
		time.Now().UTC().Unix(), familyID)
	return err
}

// RevokeRefreshByToken revokes the whole family of a refresh token issued to
// clientID. A token that is unknown, already revoked or issued to another client
// is not an error: the caller cannot tell it apart from success.
func (s *Store) RevokeRefreshByToken(ctx context.Context, token, clientID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ?
		  WHERE revoked_at IS NULL
		    AND family_id IN (SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND client_id = ?)`,
		time.Now().UTC().Unix(), crypto.HashToken(token), clientID)
	return err
}

// ActiveRefreshToken returns the binding of a refresh token that is still
// usable: neither rotated, revoked nor expired. Otherwise ErrNotFound.
func (s *Store) ActiveRefreshToken(ctx context.Context, token string) (rt RefreshToken, issuedAt, expiresAt time.Time, err error) {
	var authTime, created, expires int64
	err = s.db.QueryRowContext(ctx,
		`SELECT family_id, client_id, user_id, scope, auth_time, created_at, expires_at FROM refresh_tokens
		  WHERE token_hash = ? AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
		crypto.HashToken(token), time.Now().UTC().Unix()).
		Scan(&rt.FamilyID, &rt.ClientID, &rt.UserID, &rt.Scope, &authTime, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, time.Time{}, time.Time{}, ErrNotFound
	}
	if err != nil {
		return RefreshToken{}, time.Time{}, time.Time{}, err
	}
	rt.AuthTime = time.Unix(authTime, 0).UTC()
	return rt, time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC(), nil
}
