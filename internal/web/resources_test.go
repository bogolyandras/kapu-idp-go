package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"kapu-idp-go/internal/service"
)

const billingAud = "https://billing.example.com"

type resourceEnv struct {
	h       http.Handler
	svc     *service.Service
	bob     string // has the viewer role on billing
	carolID string // has no role
}

func newResourceEnv(t *testing.T) *resourceEnv {
	t.Helper()
	ctx := context.Background()
	h, st := newTestServer(t, false)
	svc := service.New(st, "http://localhost:8080")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := svc.CreateResource(ctx, service.CreateResourceParams{
		ID: "billing", Audience: billingAud, Scopes: []string{"billing:read", "billing:write"},
		Roles: []service.RoleParams{{Name: "viewer", Scopes: []string{"billing:read"}}},
	})
	must(err)
	_, err = svc.CreateResource(ctx, service.CreateResourceParams{
		ID: "crm", Audience: "https://crm.example.com", Scopes: []string{"crm:read"},
		Roles: []service.RoleParams{{Name: "viewer", Scopes: []string{"crm:read"}}},
	})
	must(err)
	_, _, err = svc.CreateClient(ctx, service.CreateClientParams{
		ID: "app", RedirectURIs: []string{testRedirect},
		Scopes: []string{"openid", "offline_access", "billing:read", "billing:write", "crm:read"},
	})
	must(err)
	bob, err := svc.CreateUser(ctx, service.CreateUserParams{Username: "bob", Email: "bob@example.com", Password: testPassword})
	must(err)
	_, err = svc.CreateUser(ctx, service.CreateUserParams{Username: "carol", Email: "carol@example.com", Password: testPassword})
	must(err)
	must(svc.AssignRole(ctx, bob.ID, "billing", "viewer"))
	must(svc.AssignRole(ctx, bob.ID, "crm", "viewer"))
	return &resourceEnv{h: h, svc: svc, bob: bob.ID}
}

// authorize signs username in and returns the redirect /authorize answers with.
func (e *resourceEnv) authorize(t *testing.T, username, scope string) url.Values {
	t.Helper()
	j := jar{}
	login(t, e.h, j, username, testPassword)
	return location(t, j.do(e.h, "GET", authzQuery(url.Values{"scope": {scope}}), nil)).Query()
}

func (e *resourceEnv) token(t *testing.T, form url.Values) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %q", rec.Body.String())
	}
	m["_status"] = rec.Code
	return m
}

func (e *resourceEnv) exchange(t *testing.T, code string) map[string]any {
	return e.token(t, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code},
		"redirect_uri": {testRedirect}, "code_verifier": {testVerifier},
	})
}

func TestResourceScopesEndToEnd(t *testing.T) {
	e := newResourceEnv(t)

	// A user with the role gets the scope, and the token is for that resource
	// and, because of openid, for the IdP's own /userinfo.
	q := e.authorize(t, "bob", "openid billing:read")
	if q.Get("code") == "" {
		t.Fatalf("bob: %v", q)
	}
	r := e.exchange(t, q.Get("code"))
	if r["_status"] != 200 || r["scope"] != "billing:read openid" {
		t.Fatalf("exchange: %v", r)
	}
	_, claims, _, _ := jwtParts(t, r["access_token"].(string))
	aud, _ := claims["aud"].([]any)
	if len(aud) != 2 || aud[0] != billingAud || aud[1] != "http://localhost:8080" {
		t.Fatalf("aud = %v", claims["aud"])
	}
	req := httptest.NewRequest("GET", "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+r["access_token"].(string))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("userinfo with a resource token: %d %s", rec.Code, rec.Body)
	}

	// Without openid-only scopes the audience is just the issuer.
	q = e.authorize(t, "bob", "openid")
	_, claims, _, _ = jwtParts(t, e.exchange(t, q.Get("code"))["access_token"].(string))
	if claims["aud"] != "http://localhost:8080" {
		t.Fatalf("plain openid aud = %v", claims["aud"])
	}

	// Rejections: a scope the user's roles do not grant, a user without roles,
	// and scopes from two resources in one token.
	for name, c := range map[string]struct{ user, scope string }{
		"role does not grant it": {"bob", "openid billing:write"},
		"no role at all":         {"carol", "openid billing:read"},
		"two resources":          {"bob", "openid billing:read crm:read"},
		"admin:config for user":  {"alice", "openid admin:config"},
	} {
		if got := e.authorize(t, c.user, c.scope).Get("error"); got != "invalid_scope" {
			t.Errorf("%s: error = %q", name, got)
		}
	}
}

func TestRefreshEndsWhenRoleIsRemoved(t *testing.T) {
	e := newResourceEnv(t)
	r := e.exchange(t, e.authorize(t, "bob", "openid offline_access billing:read").Get("code"))
	refresh := func(tok string) map[string]any {
		return e.token(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {tok}})
	}
	r2 := refresh(r["refresh_token"].(string))
	if r2["_status"] != 200 {
		t.Fatalf("refresh: %v", r2)
	}
	if err := e.svc.UnassignRole(context.Background(), e.bob, "billing", "viewer"); err != nil {
		t.Fatal(err)
	}
	if got := refresh(r2["refresh_token"].(string)); got["error"] != "invalid_grant" {
		t.Fatalf("after role removal: %v", got)
	}
}

func TestClientMayOnlyRequestItsScopes(t *testing.T) {
	e := newResourceEnv(t)
	// "app" has billing:read; a client registered without it cannot ask for it.
	if _, _, err := e.svc.CreateClient(context.Background(), service.CreateClientParams{
		ID: "narrow", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid"},
	}); err != nil {
		t.Fatal(err)
	}
	j := jar{}
	login(t, e.h, j, "bob", testPassword)
	u := location(t, j.do(e.h, "GET", authzQuery(url.Values{"client_id": {"narrow"}, "scope": {"openid billing:read"}}), nil))
	if u.Query().Get("error") != "invalid_scope" {
		t.Fatalf("narrow client: %s", u)
	}
}
