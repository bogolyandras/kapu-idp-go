package web

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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

const testRedirect = "https://app.example/cb"

func testChallenge() string {
	sum := sha256.Sum256([]byte("verifier-verifier-verifier-verifier-verifier"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authzQuery(extra url.Values) string {
	q := url.Values{
		"client_id":             {"app"},
		"redirect_uri":          {testRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid profile"},
		"state":                 {"xyz"},
		"code_challenge":        {testChallenge()},
		"code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		if len(v) == 1 && v[0] == "" {
			q.Del(k)
		} else {
			q[k] = v
		}
	}
	return "/authorize?" + q.Encode()
}

// newAuthzServer returns a handler with user alice and client "app", plus a
// second connection to the same database file for inspecting and aging rows.
func newAuthzServer(t *testing.T) (http.Handler, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kapu.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := service.New(st, "http://localhost:8080")
	if _, err := svc.CreateUser(ctx, service.CreateUserParams{
		Username: "alice", Email: "alice@example.com", Password: testPassword, IsAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CreateClient(ctx, service.CreateClientParams{
		ID: "app", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid", "profile"},
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	return NewHandler(st, svc, false), raw
}

func location(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d: %s", rec.Code, rec.Body.String())
	}
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestAuthorizeIssuesCode(t *testing.T) {
	h, raw := newAuthzServer(t)
	j := jar{}
	login(t, h, j, "alice", testPassword)

	rec := j.do(h, "GET", authzQuery(url.Values{"nonce": {"n-1"}}), nil)
	u := location(t, rec)
	if u.Scheme+"://"+u.Host+u.Path != testRedirect {
		t.Fatalf("redirected to %s", u)
	}
	q := u.Query()
	code := q.Get("code")
	if code == "" || q.Get("state") != "xyz" || q.Get("error") != "" {
		t.Fatalf("bad redirect: %s", u)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("missing no-store")
	}

	// Only the hash is stored, bound to the request.
	var challenge, scope, nonce, redirect string
	var exp, authTime int64
	err := raw.QueryRow(
		`SELECT code_challenge, scope, nonce, redirect_uri, expires_at, auth_time FROM auth_codes WHERE code_hash = ?`,
		crypto.HashToken(code)).Scan(&challenge, &scope, &nonce, &redirect, &exp, &authTime)
	if err != nil {
		t.Fatalf("code not stored by hash: %v", err)
	}
	if challenge != testChallenge() || scope != "openid profile" || nonce != "n-1" || redirect != testRedirect {
		t.Errorf("stored %q %q %q %q", challenge, scope, nonce, redirect)
	}
	if ttl := time.Until(time.Unix(exp, 0)); ttl <= 0 || ttl > store.AuthCodeTTL {
		t.Errorf("ttl %v", ttl)
	}
	if authTime == 0 {
		t.Error("auth_time not set")
	}
}

func TestAuthorizeRedirectsToLogin(t *testing.T) {
	h, _ := newAuthzServer(t)
	target := authzQuery(nil)
	j := jar{}
	u := location(t, j.do(h, "GET", target, nil))
	if u.Path != "/login" {
		t.Fatalf("got %s", u)
	}
	next := u.Query().Get("next")
	if safeNext(next) != next || !strings.HasPrefix(next, "/authorize?") {
		t.Fatalf("next not usable: %q", next)
	}
	// Full round trip: log in with that next, then follow it.
	tok := formCSRF(t, j.do(h, "GET", "/login?next="+url.QueryEscape(next), nil))
	rec := j.do(h, "POST", "/login", url.Values{"csrf": {tok}, "username": {"alice"}, "password": {testPassword}, "next": {next}})
	if rec.Header().Get("Location") != next {
		t.Fatalf("login redirected to %q", rec.Header().Get("Location"))
	}
	if code := location(t, j.do(h, "GET", next, nil)).Query().Get("code"); code == "" {
		t.Fatal("no code after login")
	}
}

func TestAuthorizeBadClientOrRedirectNeverRedirects(t *testing.T) {
	h, _ := newAuthzServer(t)
	j := jar{}
	login(t, h, j, "alice", testPassword)
	for name, target := range map[string]string{
		"unknown client":      authzQuery(url.Values{"client_id": {"nope"}}),
		"other redirect":      authzQuery(url.Values{"redirect_uri": {"https://evil.example/cb"}}),
		"prefix of redirect":  authzQuery(url.Values{"redirect_uri": {testRedirect + "/x"}}),
		"trailing slash":      authzQuery(url.Values{"redirect_uri": {testRedirect + "/"}}),
		"case changed":        authzQuery(url.Values{"redirect_uri": {"https://APP.example/cb"}}),
		"missing redirect":    authzQuery(url.Values{"redirect_uri": {""}}),
		"missing client":      authzQuery(url.Values{"client_id": {""}}),
		"repeated redirect":   authzQuery(nil) + "&redirect_uri=https://evil.example/cb",
		"repeated client":     authzQuery(nil) + "&client_id=app",
		"unauthenticated bad": authzQuery(url.Values{"client_id": {"nope"}}),
	} {
		rec := j.do(h, "GET", target, nil)
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Errorf("%s: got %d, location %q", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	// Even without a session an invalid client must not reach the login page.
	rec := jar{}.do(h, "GET", authzQuery(url.Values{"client_id": {"nope"}}), nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unauthenticated: %d", rec.Code)
	}
}

func TestAuthorizeRequestErrors(t *testing.T) {
	h, _ := newAuthzServer(t)
	j := jar{}
	login(t, h, j, "alice", testPassword)
	cases := map[string]struct {
		extra url.Values
		want  string
	}{
		"implicit":          {url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		"no response_type":  {url.Values{"response_type": {""}}, "unsupported_response_type"},
		"no pkce":           {url.Values{"code_challenge": {""}, "code_challenge_method": {""}}, "invalid_request"},
		"plain pkce":        {url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
		"no method":         {url.Values{"code_challenge_method": {""}}, "invalid_request"},
		"bad challenge":     {url.Values{"code_challenge": {"short"}}, "invalid_request"},
		"form_post":         {url.Values{"response_mode": {"form_post"}}, "invalid_request"},
		"request object":    {url.Values{"request": {"eyJ"}}, "request_not_supported"},
		"request_uri":       {url.Values{"request_uri": {"https://x"}}, "request_uri_not_supported"},
		"no scope":          {url.Values{"scope": {""}}, "invalid_scope"},
		"no openid":         {url.Values{"scope": {"profile"}}, "invalid_scope"},
		"scope not allowed": {url.Values{"scope": {"openid email"}}, "invalid_scope"},
		"admin scope":       {url.Values{"scope": {"openid admin:config"}}, "invalid_scope"},
		"bad prompt":        {url.Values{"prompt": {"bogus"}}, "invalid_request"},
		"none and login":    {url.Values{"prompt": {"none login"}}, "invalid_request"},
		"bad max_age":       {url.Values{"max_age": {"-1"}}, "invalid_request"},
		"long nonce":        {url.Values{"nonce": {strings.Repeat("n", 300)}}, "invalid_request"},
	}
	for name, c := range cases {
		u := location(t, j.do(h, "GET", authzQuery(c.extra), nil))
		q := u.Query()
		if u.Host != "app.example" || q.Get("error") != c.want || q.Get("state") != "xyz" || q.Get("code") != "" {
			t.Errorf("%s: got %s", name, u)
		}
	}
	// A repeated parameter after the client is verified redirects with an error.
	u := location(t, j.do(h, "GET", authzQuery(nil)+"&scope=openid", nil))
	if u.Query().Get("error") != "invalid_request" {
		t.Errorf("repeated scope: %s", u)
	}
}

func TestAuthorizePromptNone(t *testing.T) {
	h, _ := newAuthzServer(t)
	target := authzQuery(url.Values{"prompt": {"none"}})

	u := location(t, jar{}.do(h, "GET", target, nil))
	if u.Host != "app.example" || u.Query().Get("error") != "login_required" || u.Query().Get("state") != "xyz" {
		t.Fatalf("no session: %s", u)
	}

	j := jar{}
	login(t, h, j, "alice", testPassword)
	if u := location(t, j.do(h, "GET", target, nil)); u.Query().Get("code") == "" {
		t.Fatalf("with session: %s", u)
	}
}

func TestAuthorizeForcedReauthentication(t *testing.T) {
	h, raw := newAuthzServer(t)
	j := jar{}
	login(t, h, j, "alice", testPassword)

	// prompt=login: go to the login page even though signed in, and come back
	// without prompt=login so the user is not asked twice.
	u := location(t, j.do(h, "GET", authzQuery(url.Values{"prompt": {"login"}}), nil))
	if u.Path != "/login" || u.Query().Get("reauth") != "1" {
		t.Fatalf("got %s", u)
	}
	next := u.Query().Get("next")
	if strings.Contains(next, "prompt") {
		t.Errorf("next keeps prompt=login: %q", next)
	}
	if rec := j.do(h, "GET", u.String(), nil); rec.Code != http.StatusOK {
		t.Errorf("login form with reauth: %d", rec.Code)
	}
	if rec := j.do(h, "GET", "/login?next=/", nil); rec.Code != http.StatusSeeOther {
		t.Errorf("login form without reauth should skip: %d", rec.Code)
	}

	// max_age=0 behaves the same.
	u = location(t, j.do(h, "GET", authzQuery(url.Values{"max_age": {"0"}}), nil))
	if u.Path != "/login" || strings.Contains(u.Query().Get("next"), "max_age") {
		t.Errorf("max_age=0: %s", u)
	}

	// An old session fails max_age; a young one passes.
	if _, err := raw.Exec(`UPDATE sessions SET auth_time = auth_time - 600`); err != nil {
		t.Fatal(err)
	}
	if u := location(t, j.do(h, "GET", authzQuery(url.Values{"max_age": {"60"}}), nil)); u.Path != "/login" {
		t.Errorf("old session, max_age=60: %s", u)
	}
	if u := location(t, j.do(h, "GET", authzQuery(url.Values{"max_age": {"3600"}}), nil)); u.Query().Get("code") == "" {
		t.Errorf("old session, max_age=3600: %s", u)
	}
	// prompt=none with a too-old session cannot show a login page.
	u = location(t, j.do(h, "GET", authzQuery(url.Values{"max_age": {"60"}, "prompt": {"none"}}), nil))
	if u.Query().Get("error") != "login_required" {
		t.Errorf("prompt=none, old session: %s", u)
	}
}

func TestAuthorizeAdminUsersScopeNeedsAdmin(t *testing.T) {
	h, st := newTestServer(t, false)
	svc := service.New(st, "http://localhost:8080")
	ctx := context.Background()
	if _, _, err := svc.CreateClient(ctx, service.CreateClientParams{
		ID: "adminapp", RedirectURIs: []string{testRedirect}, Scopes: []string{"openid", "admin:users"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateUser(ctx, service.CreateUserParams{
		Username: "bob", Email: "bob@example.com", Password: testPassword,
	}); err != nil {
		t.Fatal(err)
	}
	target := authzQuery(url.Values{"client_id": {"adminapp"}, "scope": {"openid admin:users"}})

	ja := jar{}
	login(t, h, ja, "alice", testPassword)
	if u := location(t, ja.do(h, "GET", target, nil)); u.Query().Get("code") == "" {
		t.Errorf("admin: %s", u)
	}
	jb := jar{}
	login(t, h, jb, "bob", testPassword)
	if u := location(t, jb.do(h, "GET", target, nil)); u.Query().Get("error") != "invalid_scope" {
		t.Errorf("non-admin: %s", u)
	}
}

func TestAuthorizeKeepsExistingRedirectQuery(t *testing.T) {
	h, st := newTestServer(t, false)
	if _, _, err := service.New(st, "http://localhost:8080").CreateClient(context.Background(), service.CreateClientParams{
		ID: "app", RedirectURIs: []string{"http://localhost:3000/cb?tenant=a"}, Scopes: []string{"openid"},
	}); err != nil {
		t.Fatal(err)
	}
	j := jar{}
	login(t, h, j, "alice", testPassword)
	u := location(t, j.do(h, "GET", authzQuery(url.Values{
		"redirect_uri": {"http://localhost:3000/cb?tenant=a"}, "scope": {"openid"},
	}), nil))
	if u.Query().Get("tenant") != "a" || u.Query().Get("code") == "" {
		t.Errorf("got %s", u)
	}
}

func TestLoginNext(t *testing.T) {
	q := url.Values{"client_id": {"a"}, "prompt": {"login consent"}, "max_age": {"0"}, "state": {`a\b&c`}}
	next := loginNext(q)
	if safeNext(next) != next {
		t.Fatalf("not safe: %q", next)
	}
	u, _ := url.Parse(next)
	got := u.Query()
	if got.Get("prompt") != "consent" || got.Has("max_age") || got.Get("state") != `a\b&c` {
		t.Errorf("got %q", next)
	}
}
