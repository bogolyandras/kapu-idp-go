package store

import (
	"context"
	"time"
)

// SigningKey is a row of signing_keys. PrivateKey is PKCS#8 DER.
type SigningKey struct {
	KID        string
	Alg        string
	PrivateKey []byte
	Active     bool
	CreatedAt  time.Time
}

// ListSigningKeys returns every key: the active one first, then the rest newest first. Inactive keys stay listed so
// tokens signed with them can still be verified and published in the JWKS.
func (s *Store) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT kid, alg, private_key, active, created_at FROM signing_keys ORDER BY active DESC, created_at DESC, kid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SigningKey
	for rows.Next() {
		var k SigningKey
		var created int64
		if err := rows.Scan(&k.KID, &k.Alg, &k.PrivateKey, &k.Active, &created); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

// RotateSigningKey retires the active key of k's algorithm and stores k as the
// new active one, atomically. Keys of other algorithms are untouched.
func (s *Store) RotateSigningKey(ctx context.Context, k SigningKey) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Unix()
	if _, err := tx.ExecContext(ctx,
		`UPDATE signing_keys SET active = 0, retired_at = ? WHERE active = 1 AND alg = ?`, now, k.Alg); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO signing_keys (kid, alg, private_key, active, created_at) VALUES (?, ?, ?, 1, ?)`,
		k.KID, k.Alg, k.PrivateKey, now); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteRetiredKeys removes keys retired before the given time and returns how
// many it removed. Active keys are never removed.
func (s *Store) DeleteRetiredKeys(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM signing_keys WHERE active = 0 AND retired_at IS NOT NULL AND retired_at < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpired removes sessions, authorization codes and refresh tokens that
// expired before the given time. A rotated or revoked refresh token that has not
// expired is kept: it is what detects reuse.
func (s *Store) DeleteExpired(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for _, table := range []string{"sessions", "auth_codes", "refresh_tokens"} {
		res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE expires_at < ?`, before.Unix())
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// InsertSigningKeyIfNoActive stores k only if no active key of its algorithm
// exists yet, so two processes starting at once (server and CLI) cannot both
// create the first key. It reports whether k was stored.
func (s *Store) InsertSigningKeyIfNoActive(ctx context.Context, k SigningKey) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO signing_keys (kid, alg, private_key, active, created_at)
		 SELECT ?1, ?2, ?3, 1, ?4 WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE active = 1 AND alg = ?2)`,
		k.KID, k.Alg, k.PrivateKey, time.Now().UTC().Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
