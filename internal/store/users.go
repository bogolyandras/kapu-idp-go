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

// ListUsers returns all users ordered by username.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, username, email, password_hash, is_admin, created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var created int64
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.IsAdmin, &created); err != nil {
			return nil, err
		}
		u.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUser removes a user; sessions, codes, refresh tokens and role
// assignments cascade. Returns ErrNotFound if it does not exist.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdatePassword stores a new password hash and, in the same transaction,
// ends every session and revokes every refresh token and unused code of the
// user, so a reset also locks out whoever held the old credentials. Returns
// ErrNotFound if the user does not exist.
func (s *Store) UpdatePassword(ctx context.Context, id, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	now := time.Now().UTC().Unix()
	for _, q := range []string{
		`DELETE FROM sessions WHERE user_id = ?1`,
		`DELETE FROM auth_codes WHERE user_id = ?1`,
		`UPDATE refresh_tokens SET revoked_at = ?2 WHERE user_id = ?1 AND revoked_at IS NULL`,
	} {
		if _, err := tx.ExecContext(ctx, q, id, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
