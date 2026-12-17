package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

// SigningAlg is the only algorithm tokens are signed and accepted with. ES256 is
// widely supported by OIDC libraries and keeps keys and signatures small.
const SigningAlg = "ES256"

// JWK is a public key in JSON Web Key form (RFC 7517), as published at /jwks.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type signingKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

// keyring caches the parsed signing keys. The database stays the source of
// truth: an unknown kid triggers one reload, so a key added by another process
// is picked up without a restart.
type keyring struct {
	mu     sync.Mutex
	active *signingKey
	byKID  map[string]*signingKey
	order  []string // kids, newest first

	loadedAt time.Time
}

// keyringMaxAge bounds how long a running server keeps signing with a cached
// key after another process (the CLI) rotated it.
const keyringMaxAge = time.Minute

// load replaces the cache with the database contents, creating the first key
// if there is none. Callers hold r.mu.
func (r *keyring) load(ctx context.Context, st *store.Store) error {
	rows, err := st.ListSigningKeys(ctx)
	if err != nil {
		return err
	}
	if !slicesAnyActive(rows) {
		k, err := newSigningKey()
		if err != nil {
			return err
		}
		// If another process won the race this inserts nothing and we load its key.
		if _, err := st.InsertSigningKeyIfNoActive(ctx, k); err != nil {
			return err
		}
		if rows, err = st.ListSigningKeys(ctx); err != nil {
			return err
		}
	}
	byKID := make(map[string]*signingKey, len(rows))
	var order []string
	var active *signingKey
	for _, row := range rows {
		if row.Alg != SigningAlg {
			return fmt.Errorf("signing key %s: unsupported algorithm %q", row.KID, row.Alg)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(row.PrivateKey)
		if err != nil {
			return fmt.Errorf("signing key %s: %w", row.KID, err)
		}
		priv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || priv.Curve != elliptic.P256() {
			return fmt.Errorf("signing key %s: not a P-256 key", row.KID)
		}
		k := &signingKey{kid: row.KID, priv: priv}
		byKID[row.KID] = k
		order = append(order, row.KID)
		if row.Active && active == nil { // rows are newest first
			active = k
		}
	}
	if active == nil {
		return errors.New("no active signing key")
	}
	r.active, r.byKID, r.order = active, byKID, order
	r.loadedAt = time.Now()
	return nil
}

// newSigningKey generates a fresh ES256 key in storable form.
func newSigningKey() (store.SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return store.SigningKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return store.SigningKey{}, err
	}
	kid, err := crypto.RandomToken(12)
	if err != nil {
		return store.SigningKey{}, err
	}
	return store.SigningKey{KID: kid, Alg: SigningAlg, PrivateKey: der}, nil
}

// RotateSigningKey makes a new key the active one. Tokens signed with the old
// key stay valid: it remains in the JWKS until PruneRetiredKeys removes it.
func (s *Service) RotateSigningKey(ctx context.Context) (kid string, err error) {
	k, err := newSigningKey()
	if err != nil {
		return "", err
	}
	if err := s.st.RotateSigningKey(ctx, k); err != nil {
		return "", err
	}
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	return k.KID, s.keys.load(ctx, s.st)
}

// keyRetention is how long a retired key stays published: the lifetime of the
// longest token it could have signed, plus a margin for clock skew and caches.
const keyRetention = AccessTokenTTL + time.Hour

// Maintain deletes retired signing keys and expired sessions, codes and refresh
// tokens. It returns how many rows it removed.
func (s *Service) Maintain(ctx context.Context) (int64, error) {
	now := time.Now()
	keys, err := s.st.DeleteRetiredKeys(ctx, now.Add(-keyRetention))
	if err != nil {
		return 0, err
	}
	rows, err := s.st.DeleteExpired(ctx, now)
	return keys + rows, err
}

func slicesAnyActive(rows []store.SigningKey) bool {
	for _, r := range rows {
		if r.Active {
			return true
		}
	}
	return false
}

// activeKey returns the key new tokens are signed with.
func (s *Service) activeKey(ctx context.Context) (*signingKey, error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if s.keys.active == nil || time.Since(s.keys.loadedAt) > keyringMaxAge {
		if err := s.keys.load(ctx, s.st); err != nil {
			return nil, err
		}
	}
	return s.keys.active, nil
}

// publicKey returns the key with the given kid for verification, reloading once
// if it is not cached.
func (s *Service) publicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if k, ok := s.keys.byKID[kid]; ok {
		return &k.priv.PublicKey, nil
	}
	if err := s.keys.load(ctx, s.st); err != nil {
		return nil, err
	}
	if k, ok := s.keys.byKID[kid]; ok {
		return &k.priv.PublicKey, nil
	}
	return nil, errors.New("unknown signing key")
}

// JWKS returns the public keys tokens can be verified with, newest first.
func (s *Service) JWKS(ctx context.Context) ([]JWK, error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if err := s.keys.load(ctx, s.st); err != nil {
		return nil, err
	}
	out := make([]JWK, 0, len(s.keys.order))
	for _, kid := range s.keys.order {
		// Uncompressed point: 0x04 || X (32 bytes) || Y (32 bytes), which are the
		// fixed-width coordinates RFC 7518 section 6.2.1.2 asks for.
		pt, err := s.keys.byKID[kid].priv.PublicKey.Bytes()
		if err != nil || len(pt) != 65 {
			return nil, fmt.Errorf("signing key %s: cannot encode public key", kid)
		}
		out = append(out, JWK{
			Kty: "EC", Use: "sig", Alg: SigningAlg, Kid: kid, Crv: "P-256",
			X: base64.RawURLEncoding.EncodeToString(pt[1:33]),
			Y: base64.RawURLEncoding.EncodeToString(pt[33:]),
		})
	}
	return out, nil
}
