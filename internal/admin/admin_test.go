package admin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

const (
	testPassword = "correct horse battery"
	appOrigin    = "https://admin.example.com"
	verifier     = "0123456789012345678901234567890123456789012"
)

type env struct {
	t      *testing.T
	h      http.Handler
	svc    *service.Service
	st     *store.Store
	config string // admin:config token (machine)
	users  string // admin:users token (admin user)
	admin  store.User
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := service.New(st, "http://localhost:8080")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(svc.EnsureBuiltinResources(ctx))
	e := &env{t: t, h: NewHandler(svc), svc: svc, st: st}

	// The terraform client: confidential, machine-only.
	tf, secret, err := svc.CreateClient(ctx, service.CreateClientParams{ID: "terraform", Scopes: []string{"admin:config"}, Confidential: true})
	must(err)
	resp, err := svc.ClientCredentials(ctx, tf, "")
	must(err)
	_ = secret
	e.config = resp.AccessToken

	// The admin app: a public client; an admin user signs in with PKCE.
	app, _, err := svc.CreateClient(ctx, service.CreateClientParams{
		ID: "admin-app", RedirectURIs: []string{appOrigin + "/callback"}, Scopes: []string{"openid", "admin:users"},
	})
	must(err)
	e.admin, err = svc.CreateUser(ctx, service.CreateUserParams{Username: "root", Email: "root@example.com", Password: testPassword, IsAdmin: true})
	must(err)
	e.users = e.userToken(app, e.admin.ID, "openid admin:users")
	return e
}

func (e *env) userToken(c store.Client, userID, scope string) string {
	e.t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	code, err := e.st.CreateAuthCode(context.Background(), store.AuthCode{
		ClientID: c.ID, UserID: userID, RedirectURI: c.RedirectURIs[0], Scope: scope,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), AuthTime: time.Now(),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := e.svc.ExchangeCode(context.Background(), c, code, c.RedirectURIs[0], verifier)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.AccessToken
}

type result struct {
	*httptest.ResponseRecorder
}

func (r result) json() map[string]any {
	var m map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil {
		panic("not JSON: " + r.Body.String())
	}
	return m
}

func (e *env) do(token, method, path, body string) result {
	e.t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, Prefix+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, Prefix+path, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return result{rec}
}

func (e *env) want(r result, status int) result {
	e.t.Helper()
	if r.Code != status {
		e.t.Fatalf("status = %d, want %d; body %s", r.Code, status, r.Body.String())
	}
	return r
}

func TestAuthentication(t *testing.T) {
	e := newEnv(t)
	e.want(e.do("", "GET", "/clients", ""), 401)
	e.want(e.do("garbage", "GET", "/clients", ""), 401)
	r := e.want(e.do(e.config, "GET", "/clients", ""), 200)
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
	// Each tier reaches only its own routes.
	e.want(e.do(e.users, "GET", "/clients", ""), 403)
	e.want(e.do(e.users, "PUT", "/resources/x", `{}`), 403)
	e.want(e.do(e.config, "GET", "/users", ""), 403)
	e.want(e.do(e.config, "POST", "/users", `{}`), 403)
	// Both may read resources.
	e.want(e.do(e.config, "GET", "/resources", ""), 200)
	e.want(e.do(e.users, "GET", "/resources", ""), 200)
}

func TestTokensForOtherAudiencesAreRejected(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_, err := e.svc.CreateResource(ctx, service.CreateResourceParams{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"billing:read"}, Roles: []service.RoleParams{{Name: "v", Scopes: []string{"billing:read"}}}})
	if err != nil {
		t.Fatal(err)
	}
	cl, _, err := e.svc.CreateClient(ctx, service.CreateClientParams{ID: "b", RedirectURIs: []string{appOrigin + "/cb"}, Scopes: []string{"openid", "billing:read"}})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := e.svc.CreateUser(ctx, service.CreateUserParams{Username: "bob", Email: "bob@example.com", Password: testPassword})
	if err := e.svc.AssignRole(ctx, u.ID, "billing", "v"); err != nil {
		t.Fatal(err)
	}
	e.want(e.do(e.userToken(cl, u.ID, "openid billing:read"), "GET", "/resources", ""), 401)
}

func TestDeletedPrincipalsLoseAccess(t *testing.T) {
	e := newEnv(t)
	e.want(e.do(e.config, "GET", "/clients", ""), 200)
	e.want(e.do(e.config, "DELETE", "/clients/terraform", ""), 204)
	e.want(e.do(e.config, "GET", "/clients", ""), 401)

	// A deleted admin user stops working at once, not when the token expires.
	e.want(e.do(e.users, "GET", "/users", ""), 200)
	if err := e.st.DeleteUser(context.Background(), e.admin.ID); err != nil {
		t.Fatal(err)
	}
	e.want(e.do(e.users, "GET", "/users", ""), 401)
}

func TestClientsPut(t *testing.T) {
	e := newEnv(t)
	body := `{"name":"Web","confidential":true,"scopes":["openid","offline_access"],"redirect_uris":["https://app.example.com/cb"]}`
	r := e.want(e.do(e.config, "PUT", "/clients/web", body), 201)
	secret, _ := r.json()["client_secret"].(string)
	if secret == "" {
		t.Fatal("no secret on create")
	}
	// Same request again: update, no new secret, same secret still valid.
	r = e.want(e.do(e.config, "PUT", "/clients/web", body), 200)
	if _, ok := r.json()["client_secret"]; ok {
		t.Fatal("secret returned on update")
	}
	if _, err := e.svc.AuthenticateClient(context.Background(), "web", secret); err != nil {
		t.Fatalf("secret no longer valid: %v", err)
	}
	// Changing settings.
	r = e.want(e.do(e.config, "PUT", "/clients/web", `{"confidential":true,"scopes":["openid"],"redirect_uris":["https://other.example.com/cb"]}`), 200)
	if uris := r.json()["redirect_uris"].([]any); len(uris) != 1 || uris[0] != "https://other.example.com/cb" {
		t.Fatalf("redirect uris %v", uris)
	}
	// The type cannot change; bad redirect URIs and unknown fields are rejected.
	e.want(e.do(e.config, "PUT", "/clients/web", `{"confidential":false,"scopes":["openid"],"redirect_uris":["https://a.example.com/cb"]}`), 400)
	e.want(e.do(e.config, "PUT", "/clients/web", `{"confidential":true,"scopes":["openid"],"redirect_uris":["http://evil.example.com/cb"]}`), 400)
	e.want(e.do(e.config, "PUT", "/clients/web", `{"confidential":true,"scopes":["openid"],"redirect_uris":["https://a.example.com/*"]}`), 400)
	e.want(e.do(e.config, "PUT", "/clients/web", `{"confidential":true,"bogus":1}`), 400)
	e.want(e.do(e.config, "PUT", "/clients/bad%20id", `{"confidential":true,"scopes":["openid"],"redirect_uris":["https://a.example.com/cb"]}`), 400)
	// Content type is enforced.
	req := httptest.NewRequest("PUT", Prefix+"/clients/web", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.config)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 415 {
		t.Fatalf("no content type: %d", rec.Code)
	}

	e.want(e.do(e.config, "GET", "/clients/web", ""), 200)
	r = e.want(e.do(e.config, "GET", "/clients", ""), 200)
	if strings.Contains(r.Body.String(), "secret") {
		t.Fatal("client list mentions secrets")
	}

	// Secret rotation.
	r = e.want(e.do(e.config, "POST", "/clients/web/secret", ""), 200)
	next := r.json()["client_secret"].(string)
	if _, err := e.svc.AuthenticateClient(context.Background(), "web", secret); err == nil {
		t.Fatal("old secret still valid")
	}
	if _, err := e.svc.AuthenticateClient(context.Background(), "web", next); err != nil {
		t.Fatal(err)
	}
	e.want(e.do(e.config, "POST", "/clients/admin-app/secret", ""), 404) // public client

	e.want(e.do(e.config, "DELETE", "/clients/web", ""), 204)
	e.want(e.do(e.config, "DELETE", "/clients/web", ""), 404)
	e.want(e.do(e.config, "GET", "/clients/web", ""), 404)
}

func TestResourcesPut(t *testing.T) {
	e := newEnv(t)
	body := `{"name":"Billing","audience":"https://billing.example.com","scopes":["billing:read","billing:write"],
		"roles":[{"name":"viewer","scopes":["billing:read"]},{"name":"editor","scopes":["billing:read","billing:write"]}]}`
	r := e.want(e.do(e.config, "PUT", "/resources/billing", body), 201)
	if n := len(r.json()["roles"].([]any)); n != 2 {
		t.Fatalf("roles = %d", n)
	}
	e.want(e.do(e.config, "PUT", "/resources/billing", body), 200)

	// Assign roles, then replace the resource: kept roles keep their users.
	ctx := context.Background()
	u, _ := e.svc.CreateUser(ctx, service.CreateUserParams{Username: "bob", Email: "bob@example.com", Password: testPassword})
	e.want(e.do(e.users, "PUT", "/users/"+u.ID+"/roles/billing/viewer", ""), 204)
	e.want(e.do(e.users, "PUT", "/users/"+u.ID+"/roles/billing/editor", ""), 204)
	e.want(e.do(e.config, "PUT", "/resources/billing", `{"audience":"https://billing.example.com","scopes":["billing:read"],"roles":[{"name":"viewer","scopes":["billing:read"]}]}`), 200)
	roles, _ := e.svc.UserRoles(ctx, u.ID, "billing")
	if len(roles) != 1 || roles[0] != "viewer" {
		t.Fatalf("roles after replace = %v", roles)
	}

	// A scope a client may still request cannot be removed or deleted.
	e.want(e.do(e.config, "PUT", "/clients/app", `{"confidential":false,"scopes":["openid","billing:read"],"redirect_uris":["https://a.example.com/cb"]}`), 201)
	e.want(e.do(e.config, "PUT", "/resources/billing", `{"audience":"https://billing.example.com","scopes":[],"roles":[]}`), 400)
	e.want(e.do(e.config, "DELETE", "/resources/billing", ""), 400)

	// Scope names and audiences are unique across resources.
	e.want(e.do(e.config, "PUT", "/resources/other", `{"audience":"https://billing.example.com","scopes":[]}`), 409)
	e.want(e.do(e.config, "PUT", "/resources/other", `{"audience":"https://other.example.com","scopes":["billing:read"]}`), 409)
	// Reserved audiences, role scope not declared, invalid input.
	e.want(e.do(e.config, "PUT", "/resources/other", `{"audience":"http://localhost:8080/admin/api","scopes":[]}`), 400)
	e.want(e.do(e.config, "PUT", "/resources/other", `{"audience":"https://o.example.com","scopes":["a"],"roles":[{"name":"r","scopes":["b"]}]}`), 400)

	// The built-in resource is read-only.
	e.want(e.do(e.config, "PUT", "/resources/admin", `{"audience":"https://x.example.com","scopes":[]}`), 403)
	e.want(e.do(e.config, "DELETE", "/resources/admin", ""), 403)
	e.want(e.do(e.config, "GET", "/resources/admin", ""), 200)

	e.want(e.do(e.config, "DELETE", "/clients/app", ""), 204)
	e.want(e.do(e.config, "DELETE", "/resources/billing", ""), 204)
	e.want(e.do(e.config, "DELETE", "/resources/billing", ""), 404)
}

func TestUsers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	r := e.want(e.do(e.users, "POST", "/users", `{"username":"bob","email":"bob@example.com","password":"`+testPassword+`"}`), 201)
	m := r.json()
	id := m["id"].(string)
	if m["is_admin"] != false || strings.Contains(r.Body.String(), "password") {
		t.Fatalf("user json: %s", r.Body.String())
	}

	// No way to create an admin through the API.
	e.want(e.do(e.users, "POST", "/users", `{"username":"eve","email":"eve@example.com","password":"`+testPassword+`","is_admin":true}`), 400)
	e.want(e.do(e.users, "POST", "/users", `{"username":"eve","email":"eve@example.com","password":"short"}`), 400)
	e.want(e.do(e.users, "POST", "/users", `{"username":"bob","email":"other@example.com","password":"`+testPassword+`"}`), 409)
	if _, err := e.svc.Authenticate(ctx, "eve", testPassword); err == nil {
		t.Fatal("rejected user was created")
	}

	e.want(e.do(e.users, "GET", "/users/"+id, ""), 200)
	e.want(e.do(e.users, "GET", "/users/nope", ""), 404)
	r = e.want(e.do(e.users, "GET", "/users", ""), 200)
	if n := len(r.json()["users"].([]any)); n != 2 {
		t.Fatalf("users = %d", n)
	}
	if strings.Contains(r.Body.String(), "$argon2") {
		t.Fatal("password hash leaked")
	}

	// Password reset ends sessions and refresh tokens.
	sess, _, err := e.st.CreateSession(ctx, id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := e.st.CreateRefreshToken(ctx, store.RefreshToken{ClientID: "admin-app", UserID: id, Scope: "openid", AuthTime: time.Now()}, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.want(e.do(e.users, "PUT", "/users/"+id+"/password", `{"password":"short"}`), 400)
	e.want(e.do(e.users, "PUT", "/users/"+id+"/password", `{"password":"another long password"}`), 204)
	e.want(e.do(e.users, "PUT", "/users/nope/password", `{"password":"another long password"}`), 404)
	if _, err := e.st.SessionUser(ctx, sess); err == nil {
		t.Fatal("session survived password reset")
	}
	if _, _, err := e.st.RotateRefreshToken(ctx, rt, "admin-app", time.Hour, func(store.RefreshToken) error { return nil }); err == nil {
		t.Fatal("refresh token survived password reset")
	}
	if _, err := e.svc.Authenticate(ctx, "bob", testPassword); err == nil {
		t.Fatal("old password still works")
	}
	if _, err := e.svc.Authenticate(ctx, "bob", "another long password"); err != nil {
		t.Fatal(err)
	}

	// Role assignment.
	if _, err := e.svc.CreateResource(ctx, service.CreateResourceParams{ID: "crm", Audience: "https://crm.example.com", Scopes: []string{"crm:read"}, Roles: []service.RoleParams{{Name: "viewer", Scopes: []string{"crm:read"}}}}); err != nil {
		t.Fatal(err)
	}
	e.want(e.do(e.users, "PUT", "/users/"+id+"/roles/crm/viewer", ""), 204)
	e.want(e.do(e.users, "PUT", "/users/"+id+"/roles/crm/viewer", ""), 204) // idempotent
	e.want(e.do(e.users, "PUT", "/users/"+id+"/roles/crm/nope", ""), 404)
	e.want(e.do(e.users, "PUT", "/users/"+id+"/roles/admin/admin:users", ""), 404)
	r = e.want(e.do(e.users, "GET", "/users/"+id+"/roles", ""), 200)
	if rs := r.json()["roles"].([]any); len(rs) != 1 {
		t.Fatalf("roles = %v", rs)
	}
	e.want(e.do(e.users, "DELETE", "/users/"+id+"/roles/crm/viewer", ""), 204)
	e.want(e.do(e.users, "DELETE", "/users/"+id+"/roles/crm/viewer", ""), 404)

	// Admins cannot be deleted through the API; regular users can.
	e.want(e.do(e.users, "DELETE", "/users/"+e.admin.ID, ""), 403)
	e.want(e.do(e.users, "DELETE", "/users/"+id, ""), 204)
	e.want(e.do(e.users, "DELETE", "/users/"+id, ""), 404)
}

func TestCORS(t *testing.T) {
	e := newEnv(t)
	// Preflight: any registered redirect origin; others refused.
	req := httptest.NewRequest("OPTIONS", Prefix+"/users", nil)
	req.Header.Set("Origin", appOrigin)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != appOrigin {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil preflight: %d %v", rec.Code, rec.Header())
	}

	// The response is readable only from the token's client's own origin.
	for origin, want := range map[string]string{appOrigin: appOrigin, "https://evil.example.com": ""} {
		req := httptest.NewRequest("GET", Prefix+"/users", nil)
		req.Header.Set("Authorization", "Bearer "+e.users)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Fatalf("origin %s: ACAO = %q, want %q", origin, got, want)
		}
	}
}

func TestResourceGroupsAPI(t *testing.T) {
	e := newEnv(t)
	body := `{"audience":"https://git-a.example.com","scopes":["forgejo-a:login"],"groups":["user","admin","admin"],
		"roles":[{"name":"boss","scopes":["forgejo-a:login"],"groups":["admin","user"]},
		         {"name":"member","scopes":["forgejo-a:login"],"groups":["user"]}]}`
	r := e.want(e.do(e.config, "PUT", "/resources/forgejo-a", body), 201).json()
	if g := r["groups"].([]any); len(g) != 2 || g[0] != "admin" || g[1] != "user" {
		t.Fatalf("groups = %v", r["groups"]) // sorted, de-duplicated
	}
	if g := r["roles"].([]any)[0].(map[string]any)["groups"].([]any); len(g) != 2 {
		t.Fatalf("role groups = %v", g)
	}
	e.want(e.do(e.config, "PUT", "/resources/forgejo-a", body), 200)

	// The same group name on another resource is allowed.
	e.want(e.do(e.config, "PUT", "/resources/forgejo-b", `{"audience":"https://git-b.example.com","scopes":["forgejo-b:login"],"groups":["admin"],
		"roles":[{"name":"boss","scopes":["forgejo-b:login"],"groups":["admin"]}]}`), 201)

	// A role may only grant groups the resource defines; the name rules apply;
	// "groups" is the standard scope, not a resource scope.
	e.want(e.do(e.config, "PUT", "/resources/bad", `{"audience":"https://bad.example.com","scopes":[],"groups":["a"],"roles":[{"name":"r","groups":["b"]}]}`), 400)
	e.want(e.do(e.config, "PUT", "/resources/bad", `{"audience":"https://bad.example.com","scopes":[],"groups":["no spaces"]}`), 400)
	e.want(e.do(e.config, "PUT", "/resources/bad", `{"audience":"https://bad.example.com","scopes":["groups"]}`), 400)

	// A body without groups means no groups (replace semantics).
	ctx := context.Background()
	u, _ := e.svc.CreateUser(ctx, service.CreateUserParams{Username: "bob", Email: "bob@example.com", Password: testPassword})
	e.want(e.do(e.users, "PUT", "/users/"+u.ID+"/roles/forgejo-a/boss", ""), 204)
	e.want(e.do(e.users, "PUT", "/users/"+u.ID+"/roles/forgejo-b/boss", ""), 204)
	gs := e.want(e.do(e.users, "GET", "/users/"+u.ID+"/groups", ""), 200).json()["groups"].([]any)
	if len(gs) != 3 || gs[0].(map[string]any)["resource"] != "forgejo-a" || gs[0].(map[string]any)["group"] != "admin" ||
		gs[2].(map[string]any)["resource"] != "forgejo-b" {
		t.Fatalf("user groups = %v", gs)
	}
	e.want(e.do(e.config, "GET", "/users/"+u.ID+"/groups", ""), 403) // admin:users only
	e.want(e.do(e.users, "GET", "/users/nobody/groups", ""), 404)

	e.want(e.do(e.config, "PUT", "/resources/forgejo-a", `{"audience":"https://git-a.example.com","scopes":["forgejo-a:login"],"roles":[{"name":"boss","scopes":["forgejo-a:login"]}]}`), 200)
	gs = e.want(e.do(e.users, "GET", "/users/"+u.ID+"/groups", ""), 200).json()["groups"].([]any)
	if len(gs) != 1 || gs[0].(map[string]any)["resource"] != "forgejo-b" {
		t.Fatalf("groups after replace without groups = %v", gs)
	}
}

func TestClientsPutSigningAlg(t *testing.T) {
	e := newEnv(t)
	put := func(alg string, status int) result {
		body := `{"confidential":false,"scopes":["openid"],"redirect_uris":["https://a.example.com/cb"]` + alg + `}`
		return e.want(e.do(e.config, "PUT", "/clients/spa", body), status)
	}
	if r := put("", 201); r.json()["signing_alg"] != nil {
		t.Fatalf("default is null, got %v", r.json()["signing_alg"])
	}
	if r := put(`,"signing_alg":"RS256"`, 200); r.json()["signing_alg"] != "RS256" {
		t.Fatalf("signing_alg = %v", r.json()["signing_alg"])
	}
	if r := e.want(e.do(e.config, "GET", "/clients/spa", ""), 200); r.json()["signing_alg"] != "RS256" {
		t.Fatalf("GET signing_alg = %v", r.json()["signing_alg"])
	}
	put(`,"signing_alg":"PS256"`, 400)
	if r := put("", 200); r.json()["signing_alg"] != nil { // omitted: back to the default
		t.Fatalf("signing_alg = %v", r.json()["signing_alg"])
	}
}
