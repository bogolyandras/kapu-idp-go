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
	svc := service.New(st)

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

	code, out, errs = run(t, svc, "admin-key", "create", "--name", "ci", "--expires", "90d")
	if code != 0 || !strings.Contains(out, "key (shown once") || !strings.Contains(out, "expires:") {
		t.Fatalf("admin-key create: %d %q %q", code, out, errs)
	}
	if code, _, _ = run(t, svc, "admin-key", "create", "--name", "bad", "--expires", "soon"); code != 1 {
		t.Fatal("bad --expires accepted")
	}
	run(t, svc, "admin-key", "create", "--name", "ci-new")
	if code, _, _ = run(t, svc, "admin-key", "revoke", "ci"); code != 0 {
		t.Fatal("revoke failed")
	}
	code, out, _ = run(t, svc, "admin-key", "list")
	if code != 0 || !strings.Contains(out, "revoked") || !strings.Contains(out, "active") || strings.Contains(out, "kapu_") {
		t.Fatalf("admin-key list: %q", out)
	}

	if code, _, _ = run(t, svc, "bogus"); code == 0 {
		t.Fatal("unknown command accepted")
	}
	if code, out, _ = run(t, svc); code != 0 || !strings.Contains(out, "usage") {
		t.Fatalf("usage: %d %q", code, out)
	}
}

func TestParseLifetime(t *testing.T) {
	for in, ok := range map[string]bool{"90d": true, "24h": true, "30m": true, "0d": false, "-1d": false, "x": false, "": false, "0s": false} {
		if _, err := parseLifetime(in); (err == nil) != ok {
			t.Errorf("parseLifetime(%q): err = %v", in, err)
		}
	}
}
