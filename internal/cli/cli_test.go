package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

func run(t *testing.T, svc *service.Service, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := &CLI{Svc: svc, Out: &out, Err: &errb, ReadPassword: func(string) (string, error) { return "a long password", nil }}
	code := c.Run(context.Background(), args)
	return code, out.String(), errb.String()
}

func TestCLI(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := service.New(st, "http://localhost:8080")

	code, out, errs := run(t, svc, "admin-user", "add", "--username", "alice", "--email", "alice@example.com")
	if code != 0 || !strings.Contains(out, "created admin user alice") {
		t.Fatalf("admin-user add: %d %q %q", code, out, errs)
	}
	if u, err := st.UserByUsername(ctx, "alice"); err != nil || !u.IsAdmin {
		t.Fatalf("user: %+v %v", u, err)
	}
	if code, _, errs := run(t, svc, "admin-user", "add", "--username", "alice", "--email", "alice@example.com"); code != 1 || !strings.Contains(errs, "already exists") {
		t.Fatalf("duplicate: %d %q", code, errs)
	}
	// No way to pass a password or make non-admins on the command line.
	if code, _, _ := run(t, svc, "admin-user", "add", "--username", "bob", "--email", "b@example.com", "--password", "x"); code == 0 {
		t.Fatal("--password flag accepted")
	}
	if code, _, _ := run(t, svc, "admin-user", "add", "--username", "bob", "--email", "b@example.com", "--admin=false"); code == 0 {
		t.Fatal("--admin flag accepted")
	}

	code, out, errs = run(t, svc, "client", "add", "--id", "app", "--redirect-uri", "https://app.example.com/cb", "--redirect-uri", "http://localhost:3000/cb")
	if code != 0 || !strings.Contains(out, "client secret (shown once") {
		t.Fatalf("client add: %d %q %q", code, out, errs)
	}
	code, out, _ = run(t, svc, "client", "add", "--id", "spa", "--public", "--scope", "openid", "--redirect-uri", "https://spa.example.com/")
	if code != 0 || strings.Contains(out, "secret") {
		t.Fatalf("public client add: %d %q", code, out)
	}
	if code, out, _ := run(t, svc, "client", "add", "--id", "terraform", "--scope", "admin:config"); code != 0 || !strings.Contains(out, "client secret") {
		t.Fatalf("terraform client: %d %q", code, out)
	}
	if code, _, errs := run(t, svc, "client", "add", "--id", "bad", "--redirect-uri", "http://evil.example.com/"); code != 1 || !strings.Contains(errs, "localhost") {
		t.Fatalf("bad uri: %d %q", code, errs)
	}
	code, out, _ = run(t, svc, "client", "list")
	if code != 0 || !strings.Contains(out, "confidential") || !strings.Contains(out, "public") || !strings.Contains(out, "https://app.example.com/cb, http://localhost:3000/cb") && !strings.Contains(out, "http://localhost:3000/cb, https://app.example.com/cb") {
		t.Fatalf("client list: %q", out)
	}
	if code, out, _ = run(t, svc, "client", "delete", "spa"); code != 0 || !strings.Contains(out, "deleted") {
		t.Fatalf("client delete: %d %q", code, out)
	}
	if code, _, _ = run(t, svc, "client", "delete", "spa"); code != 1 {
		t.Fatal("deleting a missing client should fail")
	}

	if code, _, _ = run(t, svc, "bogus"); code == 0 {
		t.Fatal("unknown command accepted")
	}
	if code, out, _ = run(t, svc); code != 0 || !strings.Contains(out, "usage") {
		t.Fatalf("usage: %d %q", code, out)
	}
}

func TestCLISigningAlg(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := service.New(st, "http://localhost:8080")

	if code, _, errs := run(t, svc, "client", "add", "--id", "aws", "--public", "--scope", "openid", "--redirect-uri", "https://a.example.com/cb", "--signing-alg", "RS256"); code != 0 {
		t.Fatalf("client add: %d %q", code, errs)
	}
	if code, _, errs := run(t, svc, "client", "add", "--id", "bad", "--public", "--scope", "openid", "--redirect-uri", "https://a.example.com/cb", "--signing-alg", "HS256"); code != 1 || !strings.Contains(errs, "signing_alg") {
		t.Fatalf("bad alg: %d %q", code, errs)
	}
	if _, out, _ := run(t, svc, "client", "list"); !strings.Contains(out, "RS256") {
		t.Fatalf("client list: %q", out)
	}

	// Rotation: one algorithm, or every algorithm that has a key.
	if code, out, errs := run(t, svc, "key", "rotate", "--alg", "RS256"); code != 0 || !strings.Contains(out, "new RS256 signing key") {
		t.Fatalf("rotate RS256: %d %q %q", code, out, errs)
	}
	if code, _, _ := run(t, svc, "key", "rotate", "--alg", "PS256"); code != 1 {
		t.Fatal("unsupported algorithm accepted")
	}
	if code, out, _ := run(t, svc, "key", "rotate"); code != 0 || strings.Contains(out, "ES256") || !strings.Contains(out, "new RS256") {
		t.Fatalf("rotate all (only RS256 has a key): %d %q", code, out)
	}
	keys, _ := st.ListSigningKeys(ctx)
	if len(keys) != 2 {
		t.Fatalf("%d keys, want 2 (the first rotate created one, the second retired it)", len(keys))
	}
}
