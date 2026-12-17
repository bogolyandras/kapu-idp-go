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

// ListSigningKeys returns every key, newest first. Inactive keys stay listed so
// tokens signed with them can still be verified and published in the JWKS.
func (s *Store) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT kid, alg, private_key, active, created_at FROM signing_keys ORDER BY created_at DESC, kid`)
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

// InsertSigningKeyIfNoActive stores k only if no active key exists yet, so two
// processes starting at once (server and CLI) cannot both create the first key.
// It reports whether k was stored.
func (s *Store) InsertSigningKeyIfNoActive(ctx context.Context, k SigningKey) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO signing_keys (kid, alg, private_key, active, created_at)
		 SELECT ?, ?, ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE active = 1)`,
		k.KID, k.Alg, k.PrivateKey, time.Now().UTC().Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
