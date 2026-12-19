package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

// Signing algorithms. There is at most one active key per algorithm, and each
// client chooses which one signs its tokens. ES256 keeps keys and signatures
// small; RS256 is what many consumers (for example AWS API Gateway) expect.
const (
	AlgES256 = "ES256"
	AlgRS256 = "RS256"

	// DefaultSigningAlg is used for clients that do not choose one, unless the
	// server default is changed (SetDefaultSigningAlg).
	DefaultSigningAlg = AlgES256
)

// SupportedAlgs lists the signing algorithms, in the order discovery shows them.
var SupportedAlgs = []string{AlgES256, AlgRS256}

// ValidSigningAlg reports whether alg is a supported signing algorithm.
func ValidSigningAlg(alg string) bool { return slices.Contains(SupportedAlgs, alg) }

const (
	rsaKeyBits = 3072
	minRSABits = 2048
)

// JWK is a public key in JSON Web Key form (RFC 7517), as published at /jwks.
// EC keys fill Crv, X and Y; RSA keys fill N and E.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// signingKey is a parsed key. priv is *ecdsa.PrivateKey for ES256 and
// *rsa.PrivateKey for RS256; pub is the matching public key.
type signingKey struct {
	kid  string
	alg  string
	priv any
	pub  any
}

// keyring caches the parsed signing keys. The database stays the source of
// truth: an unknown kid triggers one reload, so a key added by another process
// is picked up without a restart.
type keyring struct {
	mu     sync.Mutex
	active map[string]*signingKey // by algorithm
	byKID  map[string]*signingKey
	order  []string // kids, newest first

	loadedAt time.Time
}

// keyringMaxAge bounds how long a running server keeps signing with a cached
// key after another process (the CLI) rotated it.
const keyringMaxAge = time.Minute

// load replaces the cache with the database contents, first creating the active
// key of every algorithm in ensure that has none. Callers hold r.mu.
func (r *keyring) load(ctx context.Context, st *store.Store, ensure ...string) error {
	rows, err := st.ListSigningKeys(ctx)
	if err != nil {
		return err
	}
	created := false
	for _, alg := range ensure {
		if slices.ContainsFunc(rows, func(k store.SigningKey) bool { return k.Active && k.Alg == alg }) {
			continue
		}
		k, err := newSigningKey(alg)
		if err != nil {
			return err
		}
		// If another process won the race this inserts nothing and we load its key.
		if _, err := st.InsertSigningKeyIfNoActive(ctx, k); err != nil {
			return err
		}
		created = true
	}
	if created {
		if rows, err = st.ListSigningKeys(ctx); err != nil {
			return err
		}
	}
	byKID := make(map[string]*signingKey, len(rows))
	active := make(map[string]*signingKey)
	var order []string
	for _, row := range rows {
		k, err := parseSigningKey(row)
		if err != nil {
			return err
		}
		byKID[row.KID] = k
		order = append(order, row.KID)
		if row.Active && active[row.Alg] == nil { // rows are newest first
			active[row.Alg] = k
		}
	}
	r.active, r.byKID, r.order = active, byKID, order
	r.loadedAt = time.Now()
	return nil
}

// parseSigningKey decodes a stored key and checks it fits its algorithm.
func parseSigningKey(row store.SigningKey) (*signingKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(row.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", row.KID, err)
	}
	switch row.Alg {
	case AlgES256:
		priv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || priv.Curve != elliptic.P256() {
			return nil, fmt.Errorf("signing key %s: not a P-256 key", row.KID)
		}
		return &signingKey{kid: row.KID, alg: row.Alg, priv: priv, pub: &priv.PublicKey}, nil
	case AlgRS256:
		priv, ok := parsed.(*rsa.PrivateKey)
		if !ok || priv.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("signing key %s: not an RSA key of at least %d bits", row.KID, minRSABits)
		}
		return &signingKey{kid: row.KID, alg: row.Alg, priv: priv, pub: &priv.PublicKey}, nil
	}
	return nil, fmt.Errorf("signing key %s: unsupported algorithm %q", row.KID, row.Alg)
}

// newSigningKey generates a fresh key for alg in storable form.
func newSigningKey(alg string) (store.SigningKey, error) {
	var priv any
	var err error
	switch alg {
	case AlgES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgRS256:
		priv, err = rsa.GenerateKey(rand.Reader, rsaKeyBits)
	default:
		return store.SigningKey{}, fmt.Errorf("unsupported signing algorithm %q", alg)
	}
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
	return store.SigningKey{KID: kid, Alg: alg, PrivateKey: der}, nil
}

// SetDefaultSigningAlg sets the algorithm of clients that do not choose one.
func (s *Service) SetDefaultSigningAlg(alg string) error {
	if !ValidSigningAlg(alg) {
		return fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	s.defaultAlg = alg
	return nil
}

// DefaultSigningAlg returns the algorithm of clients that do not choose one.
func (s *Service) DefaultSigningAlg() string {
	if s.defaultAlg == "" {
		return DefaultSigningAlg
	}
	return s.defaultAlg
}

// clientAlg resolves the algorithm that signs a client's tokens.
func (s *Service) clientAlg(ctx context.Context, clientID string) (string, error) {
	alg, err := s.st.ClientSigningAlg(ctx, clientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if alg == "" {
		return s.DefaultSigningAlg(), nil
	}
	return alg, nil
}

// EnsureKeys creates the active key of every supported algorithm, so both are
// published at /jwks from the first start and no key is generated inside a
// request (an RSA key takes about a second). A client switching to RS256 later
// therefore works at once, and verifiers can already fetch the key.
func (s *Service) EnsureKeys(ctx context.Context) error {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	return s.keys.load(ctx, s.st, SupportedAlgs...)
}

// ActiveSigningAlgs lists the algorithms that currently have an active key.
func (s *Service) ActiveSigningAlgs(ctx context.Context) ([]string, error) {
	rows, err := s.st.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range rows {
		if k.Active && !slices.Contains(out, k.Alg) {
			out = append(out, k.Alg)
		}
	}
	slices.Sort(out)
	return out, nil
}

// RotateSigningKey makes a new key of alg the active one. Tokens signed with the
// old key stay valid: it remains in the JWKS until Maintain removes it. Keys of
// other algorithms are not touched.
func (s *Service) RotateSigningKey(ctx context.Context, alg string) (kid string, err error) {
	k, err := newSigningKey(alg)
	if err != nil {
		return "", invalid("%v", err)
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

// activeKey returns the key new tokens of algorithm alg are signed with,
// creating it if there is none yet.
func (s *Service) activeKey(ctx context.Context, alg string) (*signingKey, error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if s.keys.active[alg] == nil || time.Since(s.keys.loadedAt) > keyringMaxAge {
		if err := s.keys.load(ctx, s.st, alg); err != nil {
			return nil, err
		}
	}
	k := s.keys.active[alg]
	if k == nil {
		return nil, fmt.Errorf("no active %s signing key", alg)
	}
	return k, nil
}

// verificationKey returns the public key with the given kid and the algorithm it
// is for, reloading once if it is not cached. Verification always uses the
// algorithm of the key, never the one a token's header claims.
func (s *Service) verificationKey(ctx context.Context, kid string) (pub any, alg string, err error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if k, ok := s.keys.byKID[kid]; ok {
		return k.pub, k.alg, nil
	}
	if err := s.keys.load(ctx, s.st, s.DefaultSigningAlg()); err != nil {
		return nil, "", err
	}
	if k, ok := s.keys.byKID[kid]; ok {
		return k.pub, k.alg, nil
	}
	return nil, "", errors.New("unknown signing key")
}

// JWKS returns the public keys tokens can be verified with, newest first.
func (s *Service) JWKS(ctx context.Context) ([]JWK, error) {
	s.keys.mu.Lock()
	defer s.keys.mu.Unlock()
	if err := s.keys.load(ctx, s.st, s.DefaultSigningAlg()); err != nil {
		return nil, err
	}
	out := make([]JWK, 0, len(s.keys.order))
	for _, kid := range s.keys.order {
		k := s.keys.byKID[kid]
		jwk := JWK{Use: "sig", Alg: k.alg, Kid: kid}
		switch pub := k.pub.(type) {
		case *ecdsa.PublicKey:
			// Uncompressed point: 0x04 || X (32 bytes) || Y (32 bytes), which are the
			// fixed-width coordinates RFC 7518 section 6.2.1.2 asks for.
			pt, err := pub.Bytes()
			if err != nil || len(pt) != 65 {
				return nil, fmt.Errorf("signing key %s: cannot encode public key", kid)
			}
			jwk.Kty, jwk.Crv = "EC", "P-256"
			jwk.X = base64.RawURLEncoding.EncodeToString(pt[1:33])
			jwk.Y = base64.RawURLEncoding.EncodeToString(pt[33:])
		case *rsa.PublicKey:
			// Big-endian, minimal length, no padding (RFC 7518 section 6.3.1).
			jwk.Kty = "RSA"
			jwk.N = base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
			jwk.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		default:
			return nil, fmt.Errorf("signing key %s: cannot encode public key", kid)
		}
		out = append(out, jwk)
	}
	return out, nil
}
