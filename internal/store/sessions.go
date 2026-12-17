package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"kapu-idp-go/internal/crypto"
)

// CreateSession starts a browser session for userID and returns the opaque
// session ID (to be set as a cookie) and its expiry. Only the hash is stored.
func (s *Store) CreateSession(ctx context.Context, userID string, ttl time.Duration) (string, time.Time, error) {
	id, err := crypto.RandomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_id, auth_time, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		crypto.HashToken(id), userID, now.Unix(), now.Unix(), exp.Unix())
	if err != nil {
		return "", time.Time{}, err
	}
	return id, exp, nil
}

// SessionUser returns the user owning a live (unexpired) session, or ErrNotFound.
func (s *Store) SessionUser(ctx context.Context, sessionID string) (User, error) {
	u, _, err := s.SessionUserAuth(ctx, sessionID)
	return u, err
}

// SessionUserAuth is SessionUser plus the time the user authenticated, which
// /authorize needs for max_age and the ID token's auth_time.
func (s *Store) SessionUserAuth(ctx context.Context, sessionID string) (User, time.Time, error) {
	var u User
	var created, authTime int64
	err := s.db.QueryRowContext(ctx,
		`SELECT u.id, u.username, u.email, u.password_hash, u.is_admin, u.created_at, s.auth_time
		   FROM sessions s JOIN users u ON u.id = s.user_id
		  WHERE s.id_hash = ? AND s.expires_at > ?`,
		crypto.HashToken(sessionID), time.Now().Unix()).
		Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.IsAdmin, &created, &authTime)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, time.Time{}, ErrNotFound
	}
	if err != nil {
		return User{}, time.Time{}, err
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, time.Unix(authTime, 0).UTC(), nil
}

// DeleteSession ends a session. Deleting an unknown session is not an error.
func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, crypto.HashToken(sessionID))
	return err
}
