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
	return New(st, "http://localhost:8080"), st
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

func TestMachineClientResourceScopes(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"billing:read"}}); err != nil {
		t.Fatal(err)
	}
	// A resource scope alone makes a machine client; no admin:config needed.
	c, secret, err := s.CreateClient(ctx, CreateClientParams{ID: "svc", Scopes: []string{"billing:read"}, Confidential: true})
	if err != nil || secret == "" || strings.Join(c.GrantTypes, " ") != "client_credentials" {
		t.Fatalf("machine client: %+v %v", c, err)
	}
	for name, p := range map[string]CreateClientParams{
		"public":                  {ID: "a", Scopes: []string{"billing:read"}, GrantTypes: []string{"client_credentials"}},
		"admin:users only":        {ID: "b", Scopes: []string{"admin:users"}, GrantTypes: []string{"client_credentials"}, Confidential: true},
		"oidc scopes only":        {ID: "c", Scopes: []string{"profile"}, GrantTypes: []string{"client_credentials"}, Confidential: true},
		"redirect on machine one": {ID: "d", RedirectURIs: []string{"https://a.example.com/cb"}, Scopes: []string{"billing:read"}, Confidential: true},
	} {
		if _, _, err := s.CreateClient(ctx, p); !isValidation(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	// The token carries the resource's audience and the client, but no user.
	resp, err := s.ClientCredentials(ctx, c, "")
	if err != nil || resp.Scope != "billing:read" || resp.IDToken != "" || resp.RefreshToken != "" {
		t.Fatalf("ClientCredentials: %+v %v", resp, err)
	}
}

// The admin API must not be able to create admins out of clients: admin:config
// can be given only by the CLI (CreateClient), and the API keeps it where it is.
func TestPutClientAdminConfigGuard(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	if _, _, _, err := s.PutClient(ctx, CreateClientParams{ID: "evil", Scopes: []string{"admin:config"}, Confidential: true}); !isValidation(err) {
		t.Errorf("create with admin:config via PutClient: err = %v", err)
	}
	if _, _, err := s.CreateClient(ctx, CreateClientParams{ID: "terraform", Scopes: []string{"admin:config"}, Confidential: true}); err != nil {
		t.Fatal(err)
	}
	// An existing admin:config client may be re-PUT (e.g. imported into Terraform).
	if _, _, created, err := s.PutClient(ctx, CreateClientParams{ID: "terraform", Name: "TF", Scopes: []string{"admin:config"}, Confidential: true}); err != nil || created {
		t.Errorf("re-PUT terraform: created=%v err=%v", created, err)
	}
	if _, _, _, err := s.PutClient(ctx, CreateClientParams{ID: "other", Scopes: []string{"openid"}, RedirectURIs: []string{"https://a.example.com/cb"}, Confidential: true}); err != nil {
		t.Fatal(err)
	}
	// Granting it to an existing client is refused too.
	if _, _, _, err := s.PutClient(ctx, CreateClientParams{ID: "other", Scopes: []string{"openid", "admin:config"}, RedirectURIs: []string{"https://a.example.com/cb"}, Confidential: true}); !isValidation(err) {
		t.Errorf("add admin:config to existing client: err = %v", err)
	}
}

func TestClientGrants(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	ok := []string{"https://a.example.com/cb"}

	for name, tc := range map[string]struct {
		p    CreateClientParams
		want string
	}{
		"default web":     {CreateClientParams{ID: "a", RedirectURIs: ok, Scopes: []string{"openid"}}, "authorization_code"},
		"offline":         {CreateClientParams{ID: "b", RedirectURIs: ok, Scopes: []string{"openid", "offline_access"}}, "authorization_code refresh_token"},
		"machine":         {CreateClientParams{ID: "c", Scopes: []string{"admin:config"}, Confidential: true}, "client_credentials"},
		"explicit both":   {CreateClientParams{ID: "d", RedirectURIs: ok, Scopes: []string{"openid", "admin:config"}, GrantTypes: []string{"client_credentials", "authorization_code"}, Confidential: true}, "authorization_code client_credentials"},
		"explicit narrow": {CreateClientParams{ID: "e", RedirectURIs: ok, Scopes: []string{"openid", "offline_access"}, GrantTypes: []string{"authorization_code"}}, "authorization_code"},
	} {
		c, _, err := s.CreateClient(ctx, tc.p)
		if err != nil || strings.Join(c.GrantTypes, " ") != tc.want {
			t.Errorf("%s: grants = %v, err = %v; want %q", name, c.GrantTypes, err, tc.want)
		}
	}

	for name, p := range map[string]CreateClientParams{
		"unknown grant":                 {ID: "f", RedirectURIs: ok, Scopes: []string{"openid"}, GrantTypes: []string{"password"}},
		"public client_credentials":     {ID: "g", Scopes: []string{"admin:config"}, GrantTypes: []string{"client_credentials"}},
		"client_credentials no scope":   {ID: "h", Scopes: []string{"openid"}, GrantTypes: []string{"client_credentials"}, Confidential: true},
		"refresh without code":          {ID: "i", Scopes: []string{"admin:config", "offline_access"}, GrantTypes: []string{"refresh_token", "client_credentials"}, Confidential: true},
		"refresh without offline":       {ID: "j", RedirectURIs: ok, Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code", "refresh_token"}},
		"code without redirect":         {ID: "k", Scopes: []string{"openid"}},
		"machine client with redirects": {ID: "l", RedirectURIs: ok, Scopes: []string{"admin:config"}, Confidential: true},
	} {
		if _, _, err := s.CreateClient(ctx, p); !isValidation(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
