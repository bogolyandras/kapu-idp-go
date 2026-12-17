package web

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

// authorizeParams are all request parameters /authorize looks at; a repeated
// one is an invalid_request.
var authorizeParams = []string{
	"client_id", "redirect_uri", "response_type", "response_mode", "scope", "state",
	"nonce", "code_challenge", "code_challenge_method", "prompt", "max_age",
}

// authorize is the authorization endpoint (RFC 6749 section 3.1, OIDC Core
// section 3.1.2): authorization code flow with mandatory PKCE (S256). Clients
// are first-party (registered by an admin), so there is no consent step.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()

	// Until the client and redirect URI are verified, errors must not redirect.
	if len(q["client_id"]) > 1 || len(q["redirect_uri"]) > 1 {
		s.authorizeErrorPage(w, r)
		return
	}
	client, err := s.svc.AuthorizationClient(r.Context(), q.Get("client_id"), q.Get("redirect_uri"))
	if errors.Is(err, service.ErrInvalidClient) {
		s.authorizeErrorPage(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, "authorize client lookup", err)
		return
	}
	redirectURI := q.Get("redirect_uri")

	state := ""
	if len(q["state"]) == 1 {
		state = q.Get("state")
	}
	fail := func(code, desc string) {
		params := url.Values{"error": {code}, "error_description": {desc}}
		if state != "" {
			params.Set("state", state)
		}
		redirectWith(w, r, redirectURI, params)
	}

	for _, k := range authorizeParams {
		if len(q[k]) > 1 {
			fail("invalid_request", "repeated parameter: "+k)
			return
		}
	}
	if q.Has("request") {
		fail("request_not_supported", "request objects are not supported")
		return
	}
	if q.Has("request_uri") {
		fail("request_uri_not_supported", "request_uri is not supported")
		return
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if rm := q.Get("response_mode"); rm != "" && rm != "query" {
		fail("invalid_request", "only response_mode=query is supported")
		return
	}
	if q.Get("code_challenge_method") != "S256" {
		fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	}
	if err := service.ValidateCodeChallenge(q.Get("code_challenge")); err != nil {
		fail("invalid_request", err.Error())
		return
	}
	if err := service.ValidateNonce(q.Get("nonce")); err != nil {
		fail("invalid_request", err.Error())
		return
	}
	if _, err := s.svc.AuthorizeScopes(r.Context(), client, nil, q.Get("scope")); errors.Is(err, service.ErrInvalidScope) {
		fail("invalid_scope", "scope is missing openid, not allowed for this client, or spans more than one resource")
		return
	} else if err != nil {
		s.serverError(w, r, "authorize scopes", err)
		return
	}

	var promptNone, promptLogin bool
	prompts := strings.Fields(q.Get("prompt"))
	for _, p := range prompts {
		switch p {
		case "none":
			promptNone = true
		case "login":
			promptLogin = true
		case "consent", "select_account": // no such screens; ignored
		default:
			fail("invalid_request", "unsupported prompt value")
			return
		}
	}
	if promptNone && len(prompts) > 1 {
		fail("invalid_request", "prompt=none cannot be combined with other values")
		return
	}
	maxAge := -1
	if v := q.Get("max_age"); v != "" {
		maxAge, err = strconv.Atoi(v)
		if err != nil || maxAge < 0 {
			fail("invalid_request", "invalid max_age")
			return
		}
	}

	user, _, authTime := s.currentSession(r)
	reauth := user != nil && (promptLogin || maxAge == 0 ||
		(maxAge > 0 && time.Since(authTime) > time.Duration(maxAge)*time.Second))
	if user == nil || reauth {
		if promptNone {
			fail("login_required", "no session or session too old")
			return
		}
		target := "/login?next=" + url.QueryEscape(loginNext(q))
		if reauth {
			target += "&reauth=1"
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	scopes, err := s.svc.AuthorizeScopes(r.Context(), client, user, q.Get("scope"))
	if errors.Is(err, service.ErrInvalidScope) {
		fail("invalid_scope", "scope is not allowed for this user")
		return
	}
	if err != nil {
		s.serverError(w, r, "authorize scopes", err)
		return
	}
	code, err := s.st.CreateAuthCode(r.Context(), store.AuthCode{
		ClientID:      client.ID,
		UserID:        user.ID,
		RedirectURI:   redirectURI,
		Scope:         strings.Join(scopes, " "),
		CodeChallenge: q.Get("code_challenge"),
		Nonce:         q.Get("nonce"),
		AuthTime:      authTime,
	})
	if err != nil {
		s.serverError(w, r, "create auth code", err)
		return
	}
	params := url.Values{"code": {code}}
	if state != "" {
		params.Set("state", state)
	}
	redirectWith(w, r, redirectURI, params)
}

// loginNext rebuilds the /authorize URL to return to after login. prompt=login
// and max_age=0 are dropped: the fresh login already satisfies them, and
// keeping them would send the user to the login page forever.
func loginNext(q url.Values) string {
	n := url.Values{}
	for k, vs := range q {
		n[k] = slices.Clone(vs)
	}
	if fs := strings.Fields(n.Get("prompt")); slices.Contains(fs, "login") {
		fs = slices.DeleteFunc(fs, func(p string) bool { return p == "login" })
		if len(fs) == 0 {
			n.Del("prompt")
		} else {
			n.Set("prompt", strings.Join(fs, " "))
		}
	}
	if n.Get("max_age") == "0" {
		n.Del("max_age")
	}
	return "/authorize?" + n.Encode()
}

// redirectWith sends the browser to the client's (already verified) redirect
// URI with params added to its query string.
func redirectWith(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	u, err := url.Parse(redirectURI)
	if err != nil { // cannot happen: registered URIs are validated
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	q := u.Query()
	maps.Copy(q, params)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) authorizeErrorPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusBadRequest, errorTmpl, map[string]any{
		"Message": "This sign-in request is invalid: the application is unknown or its redirect address is not registered.",
	})
}
