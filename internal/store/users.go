package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"kapu-idp-go/internal/crypto"
)

// User is an account that can sign in.
type User struct {
	ID           string
	Username     string
	Email        string
	PasswordHash string
	IsAdmin      bool
	CreatedAt    time.Time
}

// CreateUser inserts a user. passwordHash must already be an argon2id hash
// (see crypto.HashPassword). Returns ErrConflict if the username or email is taken.
func (s *Store) CreateUser(ctx context.Context, username, email, passwordHash string, isAdmin bool) (User, error) {
	id, err := crypto.RandomToken(16)
	if err != nil {
		return User{}, err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO users (id, username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, username, email, passwordHash, isAdmin, now.Unix())
	if err != nil {
		if isConflict(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return User{ID: id, Username: username, Email: email, PasswordHash: passwordHash, IsAdmin: isAdmin, CreatedAt: time.Unix(now.Unix(), 0).UTC()}, nil
}

// UserByUsername looks a user up by username (case-insensitive).
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, username, email, password_hash, is_admin, created_at FROM users WHERE username = ?`, username))
}

// UserByID looks a user up by ID.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, username, email, password_hash, is_admin, created_at FROM users WHERE id = ?`, id))
}

// CountUsers returns the number of users (used to bootstrap the first admin).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) scanUser(row *sql.Row) (User, error) {
	var u User
	var created int64
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.IsAdmin, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, nil
}
