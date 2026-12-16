package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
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
	for _, table := range []string{"users", "clients", "client_redirect_uris", "sessions", "auth_codes", "refresh_tokens", "signing_keys"} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != 1 {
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

	if n, _ := s.CountUsers(ctx); n != 0 {
		t.Fatalf("count = %d", n)
	}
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
	if n, _ := s.CountUsers(ctx); n != 1 {
		t.Fatalf("count = %d", n)
	}
}
