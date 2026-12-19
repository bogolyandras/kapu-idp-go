package service

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"kapu-idp-go/internal/store"
)

func TestKeyCreatedOnceAndReused(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "kapu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	// Several services (think: server and CLI) racing on an empty database
	// still end up with exactly one key.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := New(st, "http://localhost:8080").activeKey(ctx, AlgES256); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	keys, err := st.ListSigningKeys(ctx)
	if err != nil || len(keys) != 1 || !keys[0].Active || keys[0].Alg != AlgES256 {
		t.Fatalf("keys = %+v, %v", keys, err)
	}

	// A token from one instance verifies in another: the key is persisted.
	a, b := New(st, "http://localhost:8080"), New(st, "http://localhost:8080")
	tok, err := a.mintAccessToken(ctx, "u1", "app", "openid")
	if err != nil {
		t.Fatal(err)
	}
	c, err := b.VerifyAccessToken(ctx, tok)
	if err != nil || c.Subject != "u1" || c.ClientID != "app" || len(c.Scopes) != 1 {
		t.Fatalf("verify = %+v, %v", c, err)
	}
	jwks, err := b.JWKS(ctx)
	if err != nil || len(jwks) != 1 || jwks[0].Kid != keys[0].KID || jwks[0].Crv != "P-256" {
		t.Fatalf("jwks = %+v, %v", jwks, err)
	}
}

func TestVerifyAccessTokenRejects(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	now := time.Now()
	claims := func(mod func(jwt.MapClaims)) jwt.MapClaims {
		c := jwt.MapClaims{
			"iss": s.issuer, "aud": s.issuer, "sub": "u1", "client_id": "app", "scope": "openid",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}
		if mod != nil {
			mod(c)
		}
		return c
	}
	good, err := s.sign(ctx, AlgES256, accessTokenType, claims(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAccessToken(ctx, good); err != nil {
		t.Fatalf("good token rejected: %v", err)
	}

	signed := func(typ string, c jwt.MapClaims) string {
		tok, err := s.sign(ctx, AlgES256, typ, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	hs256, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims(nil)).SignedString([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims(nil)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	other := New(s.st, "https://other.example")

	for name, tok := range map[string]string{
		"empty":              "",
		"garbage":            "not.a.jwt",
		"expired":            signed(accessTokenType, claims(func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Hour).Unix() })),
		"no expiry":          signed(accessTokenType, claims(func(c jwt.MapClaims) { delete(c, "exp") })),
		"wrong issuer":       signed(accessTokenType, claims(func(c jwt.MapClaims) { c["iss"] = "https://evil.example" })),
		"wrong audience":     signed(accessTokenType, claims(func(c jwt.MapClaims) { c["aud"] = "app" })),
		"no client_id":       signed(accessTokenType, claims(func(c jwt.MapClaims) { delete(c, "client_id") })),
		"id token type":      signed("JWT", claims(nil)),
		"HS256":              hs256,
		"alg none":           none,
		"other issuer":       mustMint(t, other),
		"tampered signature": good[:len(good)-4] + "AAAA",
	} {
		if _, err := s.VerifyAccessToken(ctx, tok); err != ErrInvalidToken {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func mustMint(t *testing.T, s *Service) string {
	t.Helper()
	tok, err := s.mintAccessToken(context.Background(), "u1", "app", "openid")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestUserInfo(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	u, err := s.CreateUser(ctx, CreateUserParams{Username: "alice", Email: "alice@example.com", Password: "correct horse battery", IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	mint := func(user, scope string) string {
		tok, err := s.mintAccessToken(ctx, user, "app", scope)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	info, err := s.UserInfo(ctx, mint(u.ID, "openid email"))
	if err != nil || info.User.ID != u.ID || info.ClientID != "app" {
		t.Fatalf("userinfo = %+v, %v", info, err)
	}
	for name, tok := range map[string]string{
		"machine token":  mint("", "admin:config"),
		"no openid":      mint(u.ID, "email"),
		"unknown user":   mint("nobody", "openid"),
		"not even a jwt": "xyz",
	} {
		if _, err := s.UserInfo(ctx, tok); err != ErrInvalidToken {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestRotateSigningKey(t *testing.T) {
	ctx := context.Background()
	s, st := newSvc(t)
	old, err := s.mintAccessToken(ctx, "u1", "app", "openid")
	if err != nil {
		t.Fatal(err)
	}
	kid, err := s.RotateSigningKey(ctx, AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	// Old tokens still verify; new ones are signed with the new key.
	if _, err := s.VerifyAccessToken(ctx, old); err != nil {
		t.Fatalf("old token after rotation: %v", err)
	}
	fresh, err := s.mintAccessToken(ctx, "u1", "app", "openid")
	if err != nil {
		t.Fatal(err)
	}
	var hdr jwt.MapClaims
	tok, _, err := jwt.NewParser().ParseUnverified(fresh, &hdr)
	if err != nil || tok.Header["kid"] != kid {
		t.Fatalf("signed with %v, want %s (%v)", tok.Header["kid"], kid, err)
	}
	if jwks, err := s.JWKS(ctx); err != nil || len(jwks) != 2 || jwks[0].Kid != kid {
		t.Fatalf("jwks = %+v, %v", jwks, err)
	}

	// Pruning keeps a key until its retention has passed, and never the active one.
	if n, err := st.DeleteRetiredKeys(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("early prune removed %d, %v", n, err)
	}
	if n, err := st.DeleteRetiredKeys(ctx, time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("late prune removed %d, %v", n, err)
	}
	if keys, _ := st.ListSigningKeys(ctx); len(keys) != 1 || keys[0].KID != kid {
		t.Fatalf("keys after prune: %+v", keys)
	}
	if _, err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
}
