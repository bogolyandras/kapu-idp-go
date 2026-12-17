package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

const testPassword = "correct horse battery"

func newTestServer(t *testing.T, secure bool) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := service.New(st, "http://localhost:8080")
	if _, err := svc.CreateUser(context.Background(), service.CreateUserParams{
		Username: "alice", Email: "alice@example.com", Password: testPassword, IsAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	return NewHandler(st, svc, secure), st
}

// jar is a minimal cookie jar keyed by cookie name.
type jar map[string]string

func (j jar) update(rec *httptest.ResponseRecorder) {
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(j, c.Name)
		} else {
			j[c.Name] = c.Value
		}
	}
}

func (j jar) do(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.RemoteAddr = "192.0.2.1:1234"
	for k, v := range j {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	j.update(rec)
	return rec
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func formCSRF(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	m := csrfRE.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no csrf field in %q", rec.Body.String())
	}
	return m[1]
}

func login(t *testing.T, h http.Handler, j jar, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	tok := formCSRF(t, j.do(h, "GET", "/login", nil))
	return j.do(h, "POST", "/login", url.Values{"csrf": {tok}, "username": {username}, "password": {password}, "next": {"/"}})
}

func TestHealth(t *testing.T) {
	h, _ := newTestServer(t, false)
	rec := jar{}.do(h, "GET", "/health", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestLoginLogoutFlow(t *testing.T) {
	h, st := newTestServer(t, false)
	j := jar{}

	rec := login(t, h, j, "Alice", testPassword) // usernames are case-insensitive
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "kapu_session" {
			sess = c
		}
	}
	if sess == nil || !sess.HttpOnly || sess.SameSite != http.SameSiteLaxMode || sess.Secure {
		t.Fatalf("bad session cookie: %+v", sess)
	}
	if _, err := st.SessionUser(context.Background(), sess.Value); err != nil {
		t.Fatalf("session not stored: %v", err)
	}

	home := j.do(h, "GET", "/", nil)
	if !strings.Contains(home.Body.String(), "Signed in as <strong>alice</strong>") {
		t.Fatalf("home: %q", home.Body.String())
	}

	rec = j.do(h, "POST", "/logout", url.Values{"csrf": {formCSRF(t, home)}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout: %d", rec.Code)
	}
	if _, err := st.SessionUser(context.Background(), sess.Value); err == nil {
		t.Fatal("session survived logout")
	}
	if strings.Contains(j.do(h, "GET", "/", nil).Body.String(), "Signed in as") {
		t.Fatal("still signed in after logout")
	}
}

func TestLoginSecureCookies(t *testing.T) {
	h, _ := newTestServer(t, true)
	rec := login(t, h, jar{}, "alice", testPassword)
	for _, c := range rec.Result().Cookies() {
		if !c.Secure || !c.HttpOnly || !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("cookie %s: secure=%v httponly=%v", c.Name, c.Secure, c.HttpOnly)
		}
	}
}

func TestLoginGenericError(t *testing.T) {
	h, _ := newTestServer(t, false)
	a := login(t, h, jar{}, "alice", "wrong password!!")
	b := login(t, h, jar{}, "nobody", "wrong password!!")
	if a.Code != http.StatusUnauthorized || b.Code != http.StatusUnauthorized {
		t.Fatalf("codes %d %d", a.Code, b.Code)
	}
	strip := func(s string) string { return csrfRE.ReplaceAllString(s, "") }
	if strip(a.Body.String()) != strip(b.Body.String()) {
		t.Fatal("unknown user and wrong password responses differ")
	}
	if !strings.Contains(a.Body.String(), "Invalid username or password.") {
		t.Fatal("missing error message")
	}
}

func TestLoginRequiresCSRF(t *testing.T) {
	h, _ := newTestServer(t, false)
	j := jar{}
	formCSRF(t, j.do(h, "GET", "/login", nil))

	for name, tok := range map[string]string{"missing": "", "wrong": strings.Repeat("a", 43)} {
		rec := j.do(h, "POST", "/login", url.Values{"csrf": {tok}, "username": {"alice"}, "password": {testPassword}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s token: got %d", name, rec.Code)
		}
	}
	// No cookie at all.
	rec := jar{}.do(h, "POST", "/login", url.Values{"csrf": {strings.Repeat("a", 43)}, "username": {"alice"}, "password": {testPassword}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("no cookie: got %d", rec.Code)
	}
	// Logout is protected too.
	if rec := j.do(h, "POST", "/logout", url.Values{}); rec.Code != http.StatusForbidden {
		t.Errorf("logout without token: got %d", rec.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	h, _ := newTestServer(t, false)
	j := jar{}
	for i := 0; i < ipFailLimit; i++ {
		if rec := login(t, h, j, "alice", "wrong password!!"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	rec := login(t, h, j, "alice", testPassword) // even the right password is refused now
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
}

func TestSafeNext(t *testing.T) {
	cases := map[string]string{
		"/authorize?client_id=x&state=y": "/authorize?client_id=x&state=y",
		"/":                              "/",
		"":                               "/",
		"https://evil.example/":          "/",
		"//evil.example/":                "/",
		"/\\evil.example":                "/",
		"/\r\nSet-Cookie: x=y":           "/",
		"javascript:alert(1)":            "/",
		"relative":                       "/",
	}
	for in, want := range cases {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLimiterWindowExpires(t *testing.T) {
	l := newLimiter()
	now := l.now()
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		l.fail("k")
	}
	if !l.blocked("k", 3) {
		t.Fatal("expected blocked")
	}
	l.now = func() time.Time { return now.Add(failWindow + time.Second) }
	if l.blocked("k", 3) {
		t.Fatal("expected window to expire")
	}
}
