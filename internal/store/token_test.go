package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"kapu-idp-go/internal/crypto"
)

// seedTokenFixtures creates a user and a client and returns their IDs.
func seedTokenFixtures(t *testing.T, s *Store) (userID, clientID string) {
	t.Helper()
	ctx := context.Background()
	u, err := s.CreateUser(ctx, "alice", "alice@example.com", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.CreateClient(ctx, Client{ID: "app", Name: "App", Scopes: []string{"openid"},
		GrantTypes: []string{"authorization_code"}, RedirectURIs: []string{"https://app.example:8443/cb"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateClient(ctx, Client{ID: "other", Name: "Other", Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	return u.ID, c.ID
}

func TestConsumeAuthCode(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	user, client := seedTokenFixtures(t, s)
	mk := func() string {
		code, err := s.CreateAuthCode(ctx, AuthCode{ClientID: client, UserID: user, RedirectURI: "https://app.example:8443/cb",
			Scope: "openid", CodeChallenge: "c", AuthTime: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	code := mk()
	if _, err := s.ConsumeAuthCode(ctx, code, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other client: %v", err)
	}
	ac, err := s.ConsumeAuthCode(ctx, code, client)
	if err != nil || ac.UserID != user || ac.Scope != "openid" || ac.CodeChallenge != "c" {
		t.Fatalf("consume: %+v %v", ac, err)
	}

	// Reuse is reported and revokes the refresh tokens issued from the code.
	rt, err := s.CreateRefreshToken(ctx, RefreshToken{ClientID: client, UserID: user, Scope: "openid", AuthTime: time.Now()},
		crypto.HashToken(code), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAuthCode(ctx, code, client); !errors.Is(err, ErrCodeReused) {
		t.Fatalf("reuse: %v", err)
	}
	if _, _, err := s.RotateRefreshToken(ctx, rt, client, time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token from reused code still works: %v", err)
	}
	// Another client replaying the code must not revoke anything.
	other := mk()
	if _, err := s.ConsumeAuthCode(ctx, other, client); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAuthCode(ctx, other, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign replay: %v", err)
	}

	// Expired and unknown codes.
	exp := mk()
	if _, err := s.db.ExecContext(ctx, `UPDATE auth_codes SET expires_at = ? WHERE code_hash = ?`, time.Now().Unix()-1, crypto.HashToken(exp)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAuthCode(ctx, exp, client); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.ConsumeAuthCode(ctx, "nope", client); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestRotateRefreshToken(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	user, client := seedTokenFixtures(t, s)
	first, err := s.CreateRefreshToken(ctx, RefreshToken{ClientID: client, UserID: user, Scope: "openid offline_access", AuthTime: time.Unix(1000, 0)}, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRow(`SELECT token_hash FROM refresh_tokens`).Scan(&stored); err != nil || stored != crypto.HashToken(first) {
		t.Fatalf("token not stored hashed: %q %v", stored, err)
	}

	if _, _, err := s.RotateRefreshToken(ctx, first, "other", time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other client: %v", err)
	}
	// A failing check rolls the rotation back.
	boom := errors.New("boom")
	if _, _, err := s.RotateRefreshToken(ctx, first, client, time.Hour, func(RefreshToken) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("check: %v", err)
	}
	rt, second, err := s.RotateRefreshToken(ctx, first, client, time.Hour, nil)
	if err != nil || second == first || rt.UserID != user || rt.Scope != "openid offline_access" || rt.AuthTime.Unix() != 1000 {
		t.Fatalf("rotate: %+v %v", rt, err)
	}
	third, err := func() (string, error) {
		_, n, err := s.RotateRefreshToken(ctx, second, client, time.Hour, nil)
		return n, err
	}()
	if err != nil {
		t.Fatal(err)
	}

	// Replaying a retired token revokes the whole family, including the newest.
	if _, _, err := s.RotateRefreshToken(ctx, first, client, time.Hour, nil); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("reuse: %v", err)
	}
	if _, _, err := s.RotateRefreshToken(ctx, third, client, time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("family not revoked: %v", err)
	}
	// A revoked family stays NotFound rather than reporting reuse again.
	if _, _, err := s.RotateRefreshToken(ctx, first, client, time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second replay: %v", err)
	}

	// Expired tokens.
	old, err := s.CreateRefreshToken(ctx, RefreshToken{ClientID: client, UserID: user, Scope: "openid"}, "", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RotateRefreshToken(ctx, old, client, time.Hour, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
}

func TestOriginAllowed(t *testing.T) {
	s := openTest(t)
	seedTokenFixtures(t, s)
	for origin, want := range map[string]bool{
		"https://app.example:8443": true,
		"https://app.example":      false,
		"https://app.exampl":       false,
		"http://app.example:8443":  false,
		"https://%":                false,
	} {
		got, err := s.OriginAllowed(context.Background(), origin)
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", origin, got, err, want)
		}
	}
}

// Migration 004 gives existing clients the grants their scopes implied.
func TestMigration004Backfill(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, f := range []string{"001_init.sql", "004_token_endpoint.sql"} {
		if f == "004_token_endpoint.sql" {
			for id, scopes := range map[string]string{
				"tf": "admin:config", "web": "openid profile", "mobile": "openid offline_access", "x": "openid offline_access_not",
			} {
				if _, err := db.Exec(`INSERT INTO clients (id, name, scopes, created_at) VALUES (?, ?, ?, 0)`, id, id, scopes); err != nil {
					t.Fatal(err)
				}
			}
		}
		body, err := migrationsFS.ReadFile("migrations/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	for id, want := range map[string]string{
		"tf": "client_credentials", "web": "authorization_code", "mobile": "authorization_code refresh_token", "x": "authorization_code",
	} {
		var got string
		if err := db.QueryRow(`SELECT grant_types FROM clients WHERE id = ?`, id).Scan(&got); err != nil || got != want {
			t.Errorf("%s: grant_types = %q, %v; want %q", id, got, err, want)
		}
	}
}
