package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrateCreatesTablesAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"users", "clients", "client_redirect_uris", "sessions", "auth_codes", "refresh_tokens", "signing_keys", "resource_groups", "role_groups"} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing (n=%d err=%v)", table, n, err)
		}
	}
	s.Close()

	// Re-opening must not re-apply migrations.
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != 10 {
		t.Fatalf("schema_migrations rows = %d, err = %v", n, err)
	}
}

func TestForeignKeysEnforced(t *testing.T) {
	s := openTest(t)
	_, err := s.db.Exec(`INSERT INTO sessions (id_hash, user_id, auth_time, created_at, expires_at) VALUES ('h', 'nobody', 1, 1, 2)`)
	if err == nil {
		t.Fatal("expected foreign key violation")
	}
}

func TestUsers(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	u, err := s.CreateUser(ctx, "Alice", "alice@example.com", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == "" || !u.IsAdmin {
		t.Fatalf("bad user: %+v", u)
	}

	got, err := s.UserByUsername(ctx, "alice") // case-insensitive
	if err != nil || got.ID != u.ID || got.Email != "alice@example.com" || !got.IsAdmin {
		t.Fatalf("UserByUsername: %+v, %v", got, err)
	}
	if got, err = s.UserByID(ctx, u.ID); err != nil || got.Username != "Alice" {
		t.Fatalf("UserByID: %+v, %v", got, err)
	}

	if _, err := s.UserByUsername(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: err = %v", err)
	}
	if _, err := s.CreateUser(ctx, "ALICE", "other@example.com", "h", false); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate username: err = %v", err)
	}
	if _, err := s.CreateUser(ctx, "alice2", "Alice@Example.com", "h", false); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate email: err = %v", err)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	u, err := s.CreateUser(ctx, "alice", "alice@example.com", "hash", true)
	if err != nil {
		t.Fatal(err)
	}

	id, exp, err := s.CreateSession(ctx, u.ID, time.Hour)
	if err != nil || id == "" || !exp.After(time.Now()) {
		t.Fatalf("CreateSession: %q %v %v", id, exp, err)
	}
	var stored string
	if err := s.db.QueryRowContext(ctx, `SELECT id_hash FROM sessions`).Scan(&stored); err != nil || stored == id {
		t.Fatalf("session ID must be stored hashed: %q %v", stored, err)
	}
	if got, err := s.SessionUser(ctx, id); err != nil || got.ID != u.ID {
		t.Fatalf("SessionUser: %+v %v", got, err)
	}
	if _, err := s.SessionUser(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown session: %v", err)
	}

	expired, _, err := s.CreateSession(ctx, u.ID, -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}

	if err := s.DeleteSession(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session: %v", err)
	}
}

func TestClients(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	c, err := s.CreateClient(ctx, Client{ID: "app", Name: "App", SecretHash: "h", Scopes: []string{"openid", "email"}, RedirectURIs: []string{"https://b/cb", "https://a/cb"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Public() || len(c.RedirectURIs) != 2 || c.RedirectURIs[0] != "https://a/cb" || len(c.Scopes) != 2 {
		t.Fatalf("client: %+v", c)
	}
	p, err := s.CreateClient(ctx, Client{ID: "spa", Name: "SPA", Scopes: []string{"openid"}, RedirectURIs: []string{"https://s/cb"}})
	if err != nil || !p.Public() {
		t.Fatalf("public client: %+v %v", p, err)
	}
	if _, err := s.CreateClient(ctx, Client{ID: "app", Name: "x", Scopes: []string{"openid"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if list, err := s.ListClients(ctx); err != nil || len(list) != 2 || list[0].ID != "app" || len(list[0].RedirectURIs) != 2 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.DeleteClient(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_redirect_uris WHERE client_id='app'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("redirect URIs did not cascade: %d %v", n, err)
	}
	if err := s.DeleteClient(ctx, "app"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestAdminKeysTableDropped(t *testing.T) {
	s := openTest(t)
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='admin_keys'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("admin_keys still exists (n=%d err=%v)", n, err)
	}
}

func TestDeleteExpired(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	u, err := s.CreateUser(ctx, "alice", "alice@example.com", "hash", true)
	if err != nil {
		t.Fatal(err)
	}
	live, _, _ := s.CreateSession(ctx, u.ID, time.Hour)
	if _, _, err := s.CreateSession(ctx, u.ID, -time.Minute); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteExpired(ctx, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired = %d, %v; want 1", n, err)
	}
	if _, err := s.SessionUser(ctx, live); err != nil {
		t.Fatalf("live session removed: %v", err)
	}
}
