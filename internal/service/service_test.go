package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

func newSvc(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st), st
}

func isValidation(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

func TestCreateUserAndAuthenticate(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	u, err := s.CreateUser(ctx, CreateUserParams{Username: "alice", Email: "alice@example.com", Password: "a long password", IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	if !u.IsAdmin || strings.Contains(u.PasswordHash, "a long password") || !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		t.Fatalf("bad user: %+v", u)
	}

	if got, err := s.Authenticate(ctx, "ALICE", "a long password"); err != nil || got.ID != u.ID {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	for _, c := range [][2]string{{"alice", "wrong"}, {"nobody", "a long password"}, {"alice", strings.Repeat("x", 1000)}} {
		if _, err := s.Authenticate(ctx, c[0], c[1]); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%v: err = %v", c, err)
		}
	}

	if _, err := s.CreateUser(ctx, CreateUserParams{Username: "ALICE", Email: "x@example.com", Password: "a long password"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
}

func TestCreateUserValidation(t *testing.T) {
	s, _ := newSvc(t)
	good := CreateUserParams{Username: "alice", Email: "alice@example.com", Password: "a long password"}
	bad := map[string]CreateUserParams{
		"short username": {Username: "al", Email: good.Email, Password: good.Password},
		"bad chars":      {Username: "a b c", Email: good.Email, Password: good.Password},
		"bad email":      {Username: good.Username, Email: "not-an-email", Password: good.Password},
		"display email":  {Username: good.Username, Email: "Alice <alice@example.com>", Password: good.Password},
		"short password": {Username: good.Username, Email: good.Email, Password: "short"},
	}
	for name, p := range bad {
		if _, err := s.CreateUser(context.Background(), p); !isValidation(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestCreateClient(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)

	c, secret, err := s.CreateClient(ctx, CreateClientParams{
		ID: "my-app", RedirectURIs: []string{"https://app.example.com/cb", "http://localhost:3000/cb", "https://app.example.com/cb"},
		Scopes: []string{"profile", "openid"}, Confidential: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" || c.Public() || c.SecretHash != crypto.HashToken(secret) || c.SecretHash == secret {
		t.Fatalf("secret handling wrong: %q %+v", secret, c)
	}
	if c.Name != "my-app" || len(c.RedirectURIs) != 2 || strings.Join(c.Scopes, " ") != "openid profile" {
		t.Fatalf("client: %+v", c)
	}

	p, secret, err := s.CreateClient(ctx, CreateClientParams{ID: "spa", RedirectURIs: []string{"https://spa.example.com/"}, Scopes: []string{"openid"}})
	if err != nil || secret != "" || !p.Public() {
		t.Fatalf("public client: %+v %q %v", p, secret, err)
	}

	if _, _, err := s.CreateClient(ctx, CreateClientParams{ID: "spa", RedirectURIs: []string{"https://x.example.com/"}, Scopes: []string{"openid"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if list, err := s.ListClients(ctx); err != nil || len(list) != 2 || list[0].ID != "my-app" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.DeleteClient(ctx, "spa"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteClient(ctx, "spa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestRedirectURIValidation(t *testing.T) {
	for _, uri := range []string{
		"http://app.example.com/cb", // http, not loopback
		"https://app.example.com/*", // wildcard
		"https://app.example.com/cb#frag",
		"https://user:pw@app.example.com/cb",
		"/relative",
		"app.example.com/cb",
		"javascript:alert(1)",
		"myapp://callback",
		"https://",
		"https://app.example.com/a b",
		"",
	} {
		if err := validateRedirectURI(uri); err == nil {
			t.Errorf("%q: expected error", uri)
		}
	}
	for _, uri := range []string{
		"https://app.example.com/cb?x=1",
		"http://localhost:8080/cb",
		"http://127.0.0.1:9000/cb",
		"http://[::1]:9000/cb",
	} {
		if err := validateRedirectURI(uri); err != nil {
			t.Errorf("%q: %v", uri, err)
		}
	}
	if _, err := validateRedirectURIs(nil); err == nil {
		t.Error("empty list accepted")
	}
}

func TestClientValidation(t *testing.T) {
	s, _ := newSvc(t)
	ok := []string{"https://a.example.com/cb"}
	for name, p := range map[string]CreateClientParams{
		"bad id":        {ID: "has space", RedirectURIs: ok, Scopes: []string{"openid"}},
		"empty id":      {ID: "", RedirectURIs: ok, Scopes: []string{"openid"}},
		"no uris":       {ID: "a", Scopes: []string{"openid"}},
		"no openid":     {ID: "a", RedirectURIs: ok, Scopes: []string{"email"}},
		"unknown scope": {ID: "a", RedirectURIs: ok, Scopes: []string{"openid", "admin"}},
	} {
		if _, _, err := s.CreateClient(context.Background(), p); !isValidation(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestAdminScopes(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	ok := []string{"https://a.example.com/cb"}

	// Terraform-style client: confidential, admin:config only, no openid needed.
	c, secret, err := s.CreateClient(ctx, CreateClientParams{ID: "terraform", Scopes: []string{"admin:config"}, Confidential: true})
	if err != nil || secret == "" || len(c.Scopes) != 1 {
		t.Fatalf("terraform client: %+v %q %v", c, secret, err)
	}
	// Admin web app: public client with openid + admin:users.
	if _, _, err := s.CreateClient(ctx, CreateClientParams{ID: "admin-app", RedirectURIs: ok, Scopes: []string{"openid", "admin:users"}}); err != nil {
		t.Fatalf("admin app: %v", err)
	}
	for name, p := range map[string]CreateClientParams{
		"public admin:config":         {ID: "a", RedirectURIs: ok, Scopes: []string{"openid", "admin:config"}},
		"admin:users without openid":  {ID: "b", RedirectURIs: ok, Scopes: []string{"admin:users"}, Confidential: true},
		"admin:config + profile only": {ID: "c", RedirectURIs: ok, Scopes: []string{"admin:config", "profile"}, Confidential: true},
	} {
		if _, _, err := s.CreateClient(ctx, p); !isValidation(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
