package web

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

const testVerifier = "verifier-verifier-verifier-verifier-verifier"

type tokenEnv struct {
	h      http.Handler
	st     *store.Store
	raw    *sql.DB // second connection, for aging and editing rows
	userID string
	secret string // secret of the confidential client "conf"
	tfSec  string // secret of the machine client "terraform"
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kapu.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := service.New(st, "http://localhost:8080")
	u, err := svc.CreateUser(ctx, service.CreateUserParams{Username: "alice", Email: "alice@example.com", Password: testPassword, IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	e := &tokenEnv{h: NewHandler(st, svc, false), st: st, raw: raw, userID: u.ID}
	mk := func(p service.CreateClientParams) string {
		_, secret, err := svc.CreateClient(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	mk(service.CreateClientParams{ID: "app", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid", "profile", "offline_access"}})
	mk(service.CreateClientParams{ID: "norefresh", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid", "profile"}})
	e.secret = mk(service.CreateClientParams{ID: "conf", RedirectURIs: []string{"https://conf.example/cb"}, Scopes: []string{"openid", "offline_access"}, Confidential: true})
	e.tfSec = mk(service.CreateClientParams{ID: "terraform", Scopes: []string{"admin:config"}, Confidential: true})
	return e
}

// code issues an authorization code for alice, bound to the test challenge.
func (e *tokenEnv) code(t *testing.T, client, redirect, scope string) string {
	t.Helper()
	code, err := e.st.CreateAuthCode(context.Background(), store.AuthCode{
		ClientID: client, UserID: e.userID, RedirectURI: redirect, Scope: scope,
		CodeChallenge: testChallenge(), AuthTime: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

type tokenReply struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func (e *tokenEnv) post(t *testing.T, form url.Values, mod func(*http.Request)) tokenReply {
	t.Helper()
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	r := tokenReply{ResponseRecorder: rec, body: map[string]any{}}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &r.body); err != nil {
			t.Fatalf("response is not JSON: %q", rec.Body.String())
		}
	}
	return r
}

func (r tokenReply) str(k string) string { s, _ := r.body[k].(string); return s }

func (r tokenReply) wantError(t *testing.T, status int, code string) {
	t.Helper()
	if r.Code != status || r.str("error") != code {
		t.Fatalf("got %d %v; want %d %s", r.Code, r.body, status, code)
	}
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Error("error response is cacheable")
	}
}

func basic(id, secret string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret))))
	}
}

func codeForm(client, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code},
		"redirect_uri": {testRedirect}, "code_verifier": {testVerifier}}
}

func TestTokenAuthorizationCode(t *testing.T) {
	e := newTokenEnv(t)

	code := e.code(t, "app", testRedirect, "openid profile offline_access")
	r := e.post(t, codeForm("app", code), nil)
	if r.Code != 200 || r.str("token_type") != "Bearer" || r.str("access_token") == "" || r.str("refresh_token") == "" ||
		r.str("scope") != "openid profile offline_access" || r.body["expires_in"] != float64(600) {
		t.Fatalf("exchange: %d %v", r.Code, r.body)
	}
	if r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Pragma") != "no-cache" || r.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", r.Header())
	}
	refresh := r.str("refresh_token")

	// Replaying the code fails and revokes the refresh token issued from it.
	e.post(t, codeForm("app", code), nil).wantError(t, 400, "invalid_grant")
	e.post(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {refresh}}, nil).wantError(t, 400, "invalid_grant")

	// No refresh token without offline_access, or for a client without the grant.
	r = e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), nil)
	if r.Code != 200 || r.str("refresh_token") != "" {
		t.Fatalf("no offline_access: %d %v", r.Code, r.body)
	}
	r = e.post(t, codeForm("norefresh", e.code(t, "norefresh", testRedirect, "openid")), nil)
	if r.Code != 200 || r.str("refresh_token") != "" {
		t.Fatalf("client without refresh grant: %d %v", r.Code, r.body)
	}
}

func TestTokenAuthorizationCodeRejections(t *testing.T) {
	e := newTokenEnv(t)
	code := func() string { return e.code(t, "app", testRedirect, "openid") }

	cases := map[string]struct {
		mod  func(url.Values)
		code string
	}{
		"wrong verifier":     {func(f url.Values) { f.Set("code_verifier", strings.Repeat("x", 43)) }, "invalid_grant"},
		"short verifier":     {func(f url.Values) { f.Set("code_verifier", "short") }, "invalid_request"},
		"missing verifier":   {func(f url.Values) { f.Del("code_verifier") }, "invalid_request"},
		"wrong redirect":     {func(f url.Values) { f.Set("redirect_uri", "https://app.example/other") }, "invalid_grant"},
		"missing redirect":   {func(f url.Values) { f.Del("redirect_uri") }, "invalid_request"},
		"unknown code":       {func(f url.Values) { f.Set("code", "nope") }, "invalid_grant"},
		"missing code":       {func(f url.Values) { f.Del("code") }, "invalid_request"},
		"repeated parameter": {func(f url.Values) { f.Add("code", "again") }, "invalid_request"},
		"unsupported grant":  {func(f url.Values) { f.Set("grant_type", "password") }, "unsupported_grant_type"},
		"missing grant":      {func(f url.Values) { f.Del("grant_type") }, "invalid_request"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := codeForm("app", code())
			tc.mod(f)
			e.post(t, f, nil).wantError(t, 400, tc.code)
		})
	}

	// A code issued to another client is useless to this one.
	e.post(t, codeForm("norefresh", e.code(t, "app", testRedirect, "openid")), nil).wantError(t, 400, "invalid_grant")

	// Expired code.
	exp := e.code(t, "app", testRedirect, "openid")
	if _, err := e.raw.Exec(`UPDATE auth_codes SET expires_at = ? WHERE code_hash = ?`, time.Now().Unix()-1, crypto.HashToken(exp)); err != nil {
		t.Fatal(err)
	}
	e.post(t, codeForm("app", exp), nil).wantError(t, 400, "invalid_grant")
	// A failed attempt with a wrong verifier still burns the code.
	c := code()
	f := codeForm("app", c)
	f.Set("code_verifier", strings.Repeat("y", 43))
	e.post(t, f, nil).wantError(t, 400, "invalid_grant")
	e.post(t, codeForm("app", c), nil).wantError(t, 400, "invalid_grant")

	// Parameters in the URL query are ignored.
	q := codeForm("app", code())
	req := httptest.NewRequest("POST", "/token?"+q.Encode(), strings.NewReader("grant_type=authorization_code"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Fatal("query parameters accepted")
	}

	// Body must be a form.
	req = httptest.NewRequest("POST", "/token", strings.NewReader(`{"grant_type":"authorization_code"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("json body: %d", rec.Code)
	}
	// GET is not allowed.
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/token", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /token: %d", rec.Code)
	}
}

func TestTokenClientAuthentication(t *testing.T) {
	e := newTokenEnv(t)
	good := func() url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {e.code(t, "conf", "https://conf.example/cb", "openid")},
			"redirect_uri": {"https://conf.example/cb"}, "code_verifier": {testVerifier}}
	}

	// client_secret_basic, and client_secret_post.
	if r := e.post(t, good(), basic("conf", e.secret)); r.Code != 200 {
		t.Fatalf("basic: %d %v", r.Code, r.body)
	}
	f := good()
	f.Set("client_id", "conf")
	f.Set("client_secret", e.secret)
	if r := e.post(t, f, nil); r.Code != 200 {
		t.Fatalf("post: %d %v", r.Code, r.body)
	}

	// Confidential client: missing or wrong secret, unknown client, secret on a public client.
	e.post(t, good(), nil).wantError(t, 401, "invalid_client")
	r := e.post(t, good(), basic("conf", "wrong"))
	r.wantError(t, 401, "invalid_client")
	if !strings.HasPrefix(r.Header().Get("WWW-Authenticate"), "Basic") {
		t.Errorf("missing WWW-Authenticate: %v", r.Header())
	}
	e.post(t, good(), basic("nobody", "x")).wantError(t, 401, "invalid_client")
	f = codeForm("app", e.code(t, "app", testRedirect, "openid"))
	f.Set("client_secret", "anything")
	e.post(t, f, nil).wantError(t, 401, "invalid_client")
	e.post(t, url.Values{"grant_type": {"authorization_code"}}, nil).wantError(t, 401, "invalid_client")

	// Two methods at once, mismatching IDs and unknown schemes are invalid_request.
	f = good()
	f.Set("client_secret", e.secret)
	e.post(t, f, basic("conf", e.secret)).wantError(t, 400, "invalid_request")
	f = good()
	f.Set("client_id", "app")
	e.post(t, f, basic("conf", e.secret)).wantError(t, 400, "invalid_request")
	e.post(t, good(), func(r *http.Request) { r.Header.Set("Authorization", "Bearer abc") }).wantError(t, 400, "invalid_request")

	// A grant the client was not given.
	e.post(t, url.Values{"grant_type": {"client_credentials"}}, basic("conf", e.secret)).wantError(t, 400, "unauthorized_client")
	e.post(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {"norefresh"}}, nil).wantError(t, 400, "unauthorized_client")
}

func TestTokenRefreshRotation(t *testing.T) {
	e := newTokenEnv(t)
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid profile offline_access")), nil)
	first := r.str("refresh_token")
	refresh := func(tok string, extra url.Values) tokenReply {
		f := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {tok}}
		for k, v := range extra {
			f[k] = v
		}
		return e.post(t, f, nil)
	}

	// A bad scope is rejected without burning the token; a narrower one works.
	refresh(first, url.Values{"scope": {"openid admin:users"}}).wantError(t, 400, "invalid_scope")
	r = refresh(first, url.Values{"scope": {"openid"}})
	second := r.str("refresh_token")
	if r.Code != 200 || second == "" || second == first || r.str("scope") != "openid" || r.str("access_token") == "" {
		t.Fatalf("refresh: %d %v", r.Code, r.body)
	}
	// The rotated token keeps the original grant.
	r = refresh(second, nil)
	third := r.str("refresh_token")
	if r.Code != 200 || r.str("scope") != "openid profile offline_access" {
		t.Fatalf("second refresh: %d %v", r.Code, r.body)
	}

	// Other clients cannot use it.
	e.post(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"norefresh"}, "refresh_token": {third}}, nil).wantError(t, 400, "unauthorized_client")

	// Reuse of a retired token kills the family.
	refresh(first, nil).wantError(t, 400, "invalid_grant")
	refresh(third, nil).wantError(t, 400, "invalid_grant")
	refresh("", nil).wantError(t, 400, "invalid_request")
}

func TestTokenRefreshDemotedAdmin(t *testing.T) {
	ctx := context.Background()
	e := newTokenEnv(t)
	svc := service.New(e.st, "http://localhost:8080")
	if _, _, err := svc.CreateClient(ctx, service.CreateClientParams{
		ID: "adminapp", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid", "admin:users", "offline_access"},
	}); err != nil {
		t.Fatal(err)
	}
	r := e.post(t, codeForm("adminapp", e.code(t, "adminapp", testRedirect, "openid admin:users offline_access")), nil)
	if r.str("refresh_token") == "" {
		t.Fatalf("no refresh token: %v", r.body)
	}
	if _, err := e.raw.Exec(`UPDATE users SET is_admin = 0 WHERE id = ?`, e.userID); err != nil {
		t.Fatal(err)
	}
	e.post(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"adminapp"}, "refresh_token": {r.str("refresh_token")}}, nil).
		wantError(t, 400, "invalid_grant")
}

func TestTokenRefreshClientLostScope(t *testing.T) {
	e := newTokenEnv(t)
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid profile offline_access")), nil)
	tok := r.str("refresh_token")
	if _, err := e.raw.Exec(`UPDATE clients SET scopes = 'openid offline_access' WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {tok}}
	e.post(t, form, nil).wantError(t, 400, "invalid_grant")
}

func TestTokenClientCredentials(t *testing.T) {
	e := newTokenEnv(t)
	cc := func(extra url.Values, mod func(*http.Request)) tokenReply {
		f := url.Values{"grant_type": {"client_credentials"}}
		for k, v := range extra {
			f[k] = v
		}
		return e.post(t, f, mod)
	}

	r := cc(nil, basic("terraform", e.tfSec))
	if r.Code != 200 || r.str("scope") != "admin:config" || r.str("access_token") == "" || r.str("refresh_token") != "" || r.str("id_token") != "" {
		t.Fatalf("client_credentials: %d %v", r.Code, r.body)
	}
	if r := cc(url.Values{"scope": {"admin:config"}}, basic("terraform", e.tfSec)); r.Code != 200 {
		t.Fatalf("explicit scope: %d %v", r.Code, r.body)
	}
	cc(url.Values{"scope": {"admin:users"}}, basic("terraform", e.tfSec)).wantError(t, 400, "invalid_scope")
	cc(url.Values{"scope": {"admin:config openid"}}, basic("terraform", e.tfSec)).wantError(t, 400, "invalid_scope")
	cc(nil, basic("terraform", "wrong")).wantError(t, 401, "invalid_client")
	cc(url.Values{"client_id": {"app"}}, nil).wantError(t, 400, "unauthorized_client") // public client
}

// Service-to-service: a machine client holds the scopes of a resource and gets
// a token for that resource's audience, without a user.
func TestTokenClientCredentialsResourceScopes(t *testing.T) {
	e := newTokenEnv(t)
	ctx := context.Background()
	svc := service.New(e.st, "http://localhost:8080")
	for _, r := range []service.CreateResourceParams{
		{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"billing:read", "billing:write"}},
		{ID: "crm", Audience: "https://crm.example.com", Scopes: []string{"crm:read"}},
	} {
		if _, err := svc.CreateResource(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(id string, scopes ...string) string {
		_, secret, err := svc.CreateClient(ctx, service.CreateClientParams{ID: id, Scopes: scopes, Confidential: true})
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	one := mk("svc-billing", "billing:read", "billing:write")
	multi := mk("svc-multi", "billing:read", "crm:read")
	cc := func(scope, id, secret string) tokenReply {
		f := url.Values{"grant_type": {"client_credentials"}}
		if scope != "" {
			f.Set("scope", scope)
		}
		return e.post(t, f, basic(id, secret))
	}

	r := cc("", "svc-billing", one)
	if r.Code != 200 || r.str("scope") != "billing:read billing:write" || r.str("refresh_token") != "" || r.str("id_token") != "" {
		t.Fatalf("all scopes: %d %v", r.Code, r.body)
	}
	_, c := e.verified(t, r.str("access_token"))
	if c["aud"] != "https://billing.example.com" || c["client_id"] != "svc-billing" || c["sub"] != nil {
		t.Errorf("claims: %v", c)
	}
	if r := cc("billing:read", "svc-billing", one); r.Code != 200 || r.str("scope") != "billing:read" {
		t.Errorf("subset: %d %v", r.Code, r.body)
	}
	cc("crm:read", "svc-billing", one).wantError(t, 400, "invalid_scope")            // not listed by the client
	cc("billing:read openid", "svc-billing", one).wantError(t, 400, "invalid_scope") // needs a user
	cc("", "svc-multi", multi).wantError(t, 400, "invalid_scope")                    // ambiguous: two resources
	cc("billing:read crm:read", "svc-multi", multi).wantError(t, 400, "invalid_scope")
	if r := cc("crm:read", "svc-multi", multi); r.Code != 200 {
		t.Fatalf("one resource of two: %d %v", r.Code, r.body)
	} else if _, c := e.verified(t, r.str("access_token")); c["aud"] != "https://crm.example.com" {
		t.Errorf("aud: %v", c["aud"])
	}
}

func TestTokenCORS(t *testing.T) {
	e := newTokenEnv(t)
	pre := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("OPTIONS", "/token", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}
	rec := pre("https://app.example")
	h := rec.Header()
	if rec.Code != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.example" || h.Get("Access-Control-Allow-Methods") != "POST" ||
		!strings.Contains(h.Get("Access-Control-Allow-Headers"), "Authorization") || h.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight: %d %v", rec.Code, h)
	}
	for _, o := range []string{"https://evil.example", "http://app.example", "null", "", "*"} {
		if rec := pre(o); rec.Code != 403 || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("origin %q: %d %v", o, rec.Code, rec.Header())
		}
	}

	// The real response is only readable from the authenticated client's own origin.
	withOrigin := func(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), withOrigin("https://app.example"))
	if r.Code != 200 || r.Header().Get("Access-Control-Allow-Origin") != "https://app.example" || r.Header().Get("Vary") != "Origin" {
		t.Fatalf("own origin: %d %v", r.Code, r.Header())
	}
	r = e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), withOrigin("https://conf.example"))
	if r.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("another client's origin allowed: %v", r.Header())
	}
	r = e.post(t, url.Values{"grant_type": {"client_credentials"}}, func(req *http.Request) {
		basic("terraform", e.tfSec)(req)
		req.Header.Set("Origin", "https://app.example")
	})
	if r.Code != 200 || r.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("machine client got CORS: %d %v", r.Code, r.Header())
	}
	// Errors are readable cross-origin too, once the client is known.
	f := codeForm("app", "bad")
	r = e.post(t, f, withOrigin("https://app.example"))
	if r.Code != 400 || r.Header().Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("error CORS: %d %v", r.Code, r.Header())
	}
}

func TestTokenRefreshStoredHashed(t *testing.T) {
	e := newTokenEnv(t)
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid offline_access")), nil)
	rt := r.str("refresh_token")
	if rt == "" {
		t.Fatalf("no refresh token: %v", r.body)
	}
	var n int
	if err := e.raw.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE token_hash = ?`, crypto.HashToken(rt)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("refresh token not stored by hash: %d %v", n, err)
	}
}

func TestRevoke(t *testing.T) {
	e := newTokenEnv(t)
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid offline_access")), nil)
	rt := r.str("refresh_token")
	revoke := func(client, tok string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/revoke", strings.NewReader(url.Values{"token": {tok}, "client_id": {client}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	// Unknown tokens and other clients' tokens look like success but do nothing.
	if c := revoke("app", "nonsense"); c != 200 {
		t.Fatalf("unknown token: %d", c)
	}
	if c := revoke("norefresh", rt); c != 200 {
		t.Fatalf("other client: %d", c)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}
	// The family is still alive after those; rotate once to get a successor.
	next := e.post(t, refresh, nil).str("refresh_token")
	if next == "" {
		t.Fatal("refresh failed before revocation")
	}
	// Revoking the successor ends the family.
	if c := revoke("app", next); c != 200 {
		t.Fatalf("revoke: %d", c)
	}
	refresh.Set("refresh_token", next)
	e.post(t, refresh, nil).wantError(t, 400, "invalid_grant")
	// Missing token is an error; unauthenticated confidential client is rejected.
	if c := revoke("app", ""); c != 400 {
		t.Fatalf("empty token: %d", c)
	}
	if c := revoke("conf", next); c != 401 {
		t.Fatalf("unauthenticated confidential client: %d", c)
	}
}

func TestIntrospect(t *testing.T) {
	e := newTokenEnv(t)
	form := codeForm("conf", e.code(t, "conf", "https://conf.example/cb", "openid offline_access"))
	form.Set("redirect_uri", "https://conf.example/cb")
	r := e.post(t, form, basic("conf", e.secret))
	if r.Code != 200 {
		t.Fatalf("token: %v", r.body)
	}
	introspect := func(tok string, mod func(*http.Request)) tokenReply {
		rec := httptest.NewRequest("POST", "/introspect", strings.NewReader(url.Values{"token": {tok}}.Encode()))
		rec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if mod != nil {
			mod(rec)
		}
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, rec)
		out := tokenReply{ResponseRecorder: w, body: map[string]any{}}
		json.Unmarshal(w.Body.Bytes(), &out.body)
		return out
	}
	// Public clients may not introspect, whatever they send.
	introspect(r.str("access_token"), func(r *http.Request) {
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("app:")))
	}).
		wantError(t, 401, "invalid_client")

	at := introspect(r.str("access_token"), basic("conf", e.secret))
	if at.Code != 200 || at.body["active"] != true || at.body["client_id"] != "conf" || at.body["sub"] != e.userID ||
		at.body["scope"] != "openid offline_access" {
		t.Fatalf("access token: %d %v", at.Code, at.body)
	}
	if at.Header().Get("Cache-Control") != "no-store" {
		t.Error("introspection response is cacheable")
	}
	rt := introspect(r.str("refresh_token"), basic("conf", e.secret))
	if rt.body["active"] != true || rt.body["token_type"] != "refresh_token" {
		t.Fatalf("refresh token: %v", rt.body)
	}
	// Another confidential client cannot see a refresh token that is not its own.
	if got := introspect(r.str("refresh_token"), basic("terraform", e.tfSec)); got.body["active"] != false {
		t.Fatalf("foreign refresh token: %v", got.body)
	}
	for _, tok := range []string{"garbage", "a.b.c", r.str("access_token") + "x"} {
		if got := introspect(tok, basic("conf", e.secret)); got.Code != 200 || got.body["active"] != false || len(got.body) != 1 {
			t.Fatalf("%q: %d %v", tok, got.Code, got.body)
		}
	}
	// A rotated refresh token is no longer active.
	e.post(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.str("refresh_token")}}, basic("conf", e.secret))
	if got := introspect(r.str("refresh_token"), basic("conf", e.secret)); got.body["active"] != false {
		t.Fatalf("rotated refresh token: %v", got.body)
	}
}
