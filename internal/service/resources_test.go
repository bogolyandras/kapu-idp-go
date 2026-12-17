package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestEnsureBuiltinResourcesResyncsAudience(t *testing.T) {
	ctx := context.Background()
	s, st := newSvc(t)
	if err := s.EnsureBuiltinResources(ctx); err != nil {
		t.Fatal(err)
	}
	moved := New(st, "https://id.example.com")
	if err := moved.EnsureBuiltinResources(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := moved.GetResource(ctx, AdminResourceID)
	if err != nil || r.Audience != "https://id.example.com/admin/api" {
		t.Fatalf("audience: %+v, %v", r, err)
	}
}

func TestEnsureBuiltinResources(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	for i := 0; i < 2; i++ { // idempotent
		if err := s.EnsureBuiltinResources(ctx); err != nil {
			t.Fatal(err)
		}
	}
	r, err := s.GetResource(ctx, AdminResourceID)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Builtin || r.Audience != "http://localhost:8080/admin/api" ||
		!slices.Equal(r.Scopes, []string{"admin:config", "admin:users"}) {
		t.Fatalf("admin resource: %+v", r)
	}
	if err := s.DeleteResource(ctx, AdminResourceID); !errors.Is(err, ErrProtected) {
		t.Fatalf("delete builtin: %v", err)
	}
}

func TestCreateResource(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	r, err := s.CreateResource(ctx, CreateResourceParams{
		ID: "billing", Audience: "https://billing.example.com",
		Scopes: []string{"invoices:write", "invoices:read", "invoices:read"},
		Roles: []RoleParams{
			{Name: "viewer", Scopes: []string{"invoices:read"}},
			{Name: "empty"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "billing" || !slices.Equal(r.Scopes, []string{"invoices:read", "invoices:write"}) || len(r.Roles) != 2 {
		t.Fatalf("resource: %+v", r)
	}
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://other.example.com"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate id: %v", err)
	}
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "other", Audience: "https://billing.example.com"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate audience: %v", err)
	}
}

func TestCreateResourceValidation(t *testing.T) {
	s, _ := newSvc(t)
	ok := "https://api.example.com"
	bad := map[string]CreateResourceParams{
		"bad id":              {ID: "-x", Audience: ok},
		"no audience":         {ID: "a"},
		"relative audience":   {ID: "a", Audience: "api/v1"},
		"audience fragment":   {ID: "a", Audience: ok + "#x"},
		"http audience":       {ID: "a", Audience: "http://api.example.com"},
		"issuer audience":     {ID: "a", Audience: "http://localhost:8080"},
		"issuer with slash":   {ID: "a", Audience: "http://localhost:8080/"},
		"admin audience":      {ID: "a", Audience: "http://localhost:8080/admin/api"},
		"reserved scope":      {ID: "a", Audience: ok, Scopes: []string{"openid"}},
		"admin scope":         {ID: "a", Audience: ok, Scopes: []string{"admin:config"}},
		"scope with space":    {ID: "a", Audience: ok, Scopes: []string{"a b"}},
		"bad role name":       {ID: "a", Audience: ok, Roles: []RoleParams{{Name: "a b"}}},
		"duplicate role":      {ID: "a", Audience: ok, Roles: []RoleParams{{Name: "r"}, {Name: "r"}}},
		"undeclared role use": {ID: "a", Audience: ok, Scopes: []string{"x"}, Roles: []RoleParams{{Name: "r", Scopes: []string{"y"}}}},
	}
	for name, p := range bad {
		if _, err := s.CreateResource(context.Background(), p); !isValidation(err) {
			t.Errorf("%s: err = %v, want validation error", name, err)
		}
	}
	for id, aud := range map[string]string{"local": "http://localhost:3000/api", "urn": "urn:example:billing"} {
		if _, err := s.CreateResource(context.Background(), CreateResourceParams{ID: id, Audience: aud}); err != nil {
			t.Errorf("audience %q: %v", aud, err)
		}
	}
}

func TestAssignRoles(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	u, err := s.CreateUser(ctx, CreateUserParams{Username: "alice", Email: "alice@example.com", Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://billing.example.com",
		Scopes: []string{"read"}, Roles: []RoleParams{{Name: "viewer", Scopes: []string{"read"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignRole(ctx, u.ID, "billing", "viewer"); err != nil {
		t.Fatal(err)
	}
	if roles, _ := s.UserRoles(ctx, u.ID, "billing"); !slices.Equal(roles, []string{"viewer"}) {
		t.Fatalf("roles = %v", roles)
	}
	if err := s.AssignRole(ctx, u.ID, "billing", "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown role: %v", err)
	}
	if err := s.UnassignRole(ctx, u.ID, "billing", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnassignRole(ctx, u.ID, "billing", "viewer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second unassign: %v", err)
	}
	if err := s.DeleteResource(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete unknown: %v", err)
	}
}

func TestAccessTokenAudience(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	aud := func(scope string) any {
		t.Helper()
		tok, err := s.mintAccessToken(ctx, "u1", "app", scope)
		if err != nil {
			t.Fatal(err)
		}
		_, claims := parseUnverified(t, tok)
		return claims["aud"]
	}
	if got := aud("openid"); got != "http://localhost:8080" {
		t.Errorf("openid: %v", got)
	}
	if got := aud("read"); got != "https://billing.example.com" {
		t.Errorf("resource only: %v", got)
	}
	if got, _ := aud("openid read").([]any); len(got) != 2 || got[0] != "https://billing.example.com" || got[1] != "http://localhost:8080" {
		t.Errorf("openid + resource: %v", got)
	}
	if got := aud("admin:config"); got != "http://localhost:8080/admin/api" {
		t.Errorf("admin: %v", got)
	}
	if _, err := s.mintAccessToken(ctx, "u1", "app", "read admin:users"); err == nil {
		t.Error("a token for two resources must not be minted")
	}

	// A resource server accepts only tokens that list its audience.
	tok, _ := s.mintAccessToken(ctx, "u1", "app", "openid read")
	if _, err := s.VerifyAccessTokenFor(ctx, tok, "https://billing.example.com"); err != nil {
		t.Errorf("billing: %v", err)
	}
	if _, err := s.VerifyAccessTokenFor(ctx, tok, "http://localhost:8080/admin/api"); err != ErrInvalidToken {
		t.Errorf("admin API must reject a billing token: %v", err)
	}
}

func TestClientScopesIncludeResourceScopes(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	ok := []string{"https://app.example/cb"}
	if _, _, err := s.CreateClient(ctx, CreateClientParams{ID: "a", RedirectURIs: ok, Scopes: []string{"openid", "read"}}); !isValidation(err) {
		t.Fatalf("scope no resource defines: %v", err)
	}
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateClient(ctx, CreateClientParams{ID: "a", RedirectURIs: ok, Scopes: []string{"openid", "read"}}); err != nil {
		t.Fatal(err)
	}
	// Another resource cannot reuse the name.
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "other", Audience: "https://other.example.com", Scopes: []string{"read"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate scope name: %v", err)
	}
}

// parseUnverified decodes a JWT's header and claims without checking it.
func parseUnverified(t *testing.T, tok string) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	for i, dst := range []*map[string]any{&header, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(b, dst) != nil {
			t.Fatalf("bad JWT part %d", i)
		}
	}
	return header, claims
}
