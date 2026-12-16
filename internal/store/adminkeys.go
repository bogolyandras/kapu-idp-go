package store

import (
	"context"
	"database/sql"
	"time"
)

// AdminKey is the stored metadata of an admin API key. The key itself is
// never stored, only its hash.
type AdminKey struct {
	Name      string
	CreatedAt time.Time
	ExpiresAt *time.Time // nil: never expires
	RevokedAt *time.Time // nil: not revoked
}

// Active reports whether the key is neither revoked nor expired at t.
func (k AdminKey) Active(t time.Time) bool {
	if k.RevokedAt != nil {
		return false
	}
	return k.ExpiresAt == nil || t.Before(*k.ExpiresAt)
}

// CreateAdminKey stores a key hash (see crypto.HashToken). Returns ErrConflict
// if the name is taken.
func (s *Store) CreateAdminKey(ctx context.Context, name, keyHash string, expiresAt *time.Time) (AdminKey, error) {
	now := time.Now().UTC()
	var exp any
	if expiresAt != nil {
		exp = expiresAt.Unix()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_keys (name, key_hash, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		name, keyHash, now.Unix(), exp)
	if err != nil {
		if isConflict(err) {
			return AdminKey{}, ErrConflict
		}
		return AdminKey{}, err
	}
	k := AdminKey{Name: name, CreatedAt: time.Unix(now.Unix(), 0).UTC()}
	if expiresAt != nil {
		e := time.Unix(expiresAt.Unix(), 0).UTC()
		k.ExpiresAt = &e
	}
	return k, nil
}

// ListAdminKeys returns all keys, oldest first.
func (s *Store) ListAdminKeys(ctx context.Context) ([]AdminKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT name, created_at, expires_at, revoked_at FROM admin_keys ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []AdminKey
	for rows.Next() {
		var k AdminKey
		var created int64
		var exp, rev sql.NullInt64
		if err := rows.Scan(&k.Name, &created, &exp, &rev); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0).UTC()
		if exp.Valid {
			t := time.Unix(exp.Int64, 0).UTC()
			k.ExpiresAt = &t
		}
		if rev.Valid {
			t := time.Unix(rev.Int64, 0).UTC()
			k.RevokedAt = &t
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// RevokeAdminKey marks the named key revoked. Revoking an already revoked key
// succeeds and keeps the original timestamp. Returns ErrNotFound if no such key.
func (s *Store) RevokeAdminKey(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE admin_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE name = ?`,
		time.Now().Unix(), name)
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
