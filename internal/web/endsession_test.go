package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const logoutURI = "https://app.example/bye"

func TestEndSession(t *testing.T) {
	e := newTokenEnv(t)
	if _, err := e.raw.Exec(`INSERT INTO client_post_logout_uris (client_id, uri) VALUES ('app', ?)`, logoutURI); err != nil {
		t.Fatal(err)
	}
	idToken := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), nil).str("id_token")
	if idToken == "" {
		t.Fatal("no id_token")
	}
	csrf := strings.Repeat("c", 43)

	do := func(method string, params url.Values, session string) *httptest.ResponseRecorder {
		var req *http.Request
		if method == "GET" {
			req = httptest.NewRequest("GET", "/end_session?"+params.Encode(), nil)
		} else {
			req = httptest.NewRequest("POST", "/end_session", strings.NewReader(params.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.AddCookie(&http.Cookie{Name: "kapu_csrf", Value: csrf})
		if session != "" {
			req.AddCookie(&http.Cookie{Name: "kapu_session", Value: session})
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}
	newSession := func() string {
		id, _, err := e.st.CreateSession(t.Context(), e.userID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	good := url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {logoutURI}, "state": {"xyz"}}

	// A GET only asks for confirmation; the session survives.
	sess := newSession()
	if rec := do("GET", good, sess); rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="confirm"`) {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := e.st.SessionUser(t.Context(), sess); err != nil {
		t.Fatalf("GET ended the session: %v", err)
	}

	// Rejected requests never redirect and never end the session.
	bad := map[string]url.Values{
		"unregistered uri":   {"id_token_hint": {idToken}, "post_logout_redirect_uri": {"https://evil.example/"}},
		"prefix of uri":      {"id_token_hint": {idToken}, "post_logout_redirect_uri": {logoutURI + "/x"}},
		"uri without client": {"post_logout_redirect_uri": {logoutURI}},
		"garbage hint":       {"id_token_hint": {"garbage"}},
		"access token":       {"id_token_hint": {e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), nil).str("access_token")}},
		"client mismatch":    {"id_token_hint": {idToken}, "client_id": {"norefresh"}},
		"repeated param":     {"state": {"a", "b"}},
	}
	for name, p := range bad {
		p.Set("confirm", "1")
		p.Set("csrf", csrf)
		if rec := do("POST", p, sess); rec.Code != 400 || rec.Header().Get("Location") != "" {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	if _, err := e.st.SessionUser(t.Context(), sess); err != nil {
		t.Fatalf("a rejected request ended the session: %v", err)
	}

	// Confirming needs the CSRF token.
	p := url.Values{"id_token_hint": {idToken}, "confirm": {"1"}, "csrf": {"wrong"}}
	if rec := do("POST", p, sess); rec.Code != 403 {
		t.Fatalf("no csrf: %d", rec.Code)
	}

	// Confirmed: the session ends and the browser goes to the registered URI with state.
	good.Set("confirm", "1")
	good.Set("csrf", csrf)
	rec := do("POST", good, sess)
	if rec.Code != 303 || rec.Header().Get("Location") != logoutURI+"?state=xyz" {
		t.Fatalf("confirm: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := e.st.SessionUser(t.Context(), sess); err == nil {
		t.Fatal("session still alive")
	}

	// Without a session there is nothing to confirm; client_id alone identifies the client.
	rec = do("GET", url.Values{"client_id": {"app"}, "post_logout_redirect_uri": {logoutURI}}, "")
	if rec.Code != 303 || rec.Header().Get("Location") != logoutURI {
		t.Fatalf("no session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do("GET", nil, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Signed out") {
		t.Fatalf("plain logout: %d", rec.Code)
	}
}
