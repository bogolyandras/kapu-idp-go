package web

import (
	"encoding/json"
	"errors"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

// tokenParams are the form parameters /token looks at; a repeated one is an
// invalid_request (RFC 6749 section 3.2).
var tokenParams = []string{
	"grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "scope",
	"client_id", "client_secret",
}

// token is the token endpoint (RFC 6749 section 3.2): authorization_code with
// PKCE, refresh_token with rotation, and client_credentials.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	client, form, ok := s.clientRequest(w, r, tokenParams)
	if !ok {
		return
	}
	var err error

	var resp service.TokenResponse
	switch form.Get("grant_type") {
	case "authorization_code":
		resp, err = s.svc.ExchangeCode(r.Context(), client, form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier"))
	case "refresh_token":
		resp, err = s.svc.Refresh(r.Context(), client, form.Get("refresh_token"), form.Get("scope"))
	case "client_credentials":
		resp, err = s.svc.ClientCredentials(r.Context(), client, form.Get("scope"))
	case "":
		err = service.OAuthErr("invalid_request", "grant_type is required")
	default:
		err = service.OAuthErr("unsupported_grant_type", "grant_type is not supported")
	}
	if err != nil {
		s.tokenFailure(w, r, err)
		return
	}

	body := map[string]any{
		"access_token": resp.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   resp.ExpiresIn,
		"scope":        resp.Scope,
	}
	if resp.RefreshToken != "" {
		body["refresh_token"] = resp.RefreshToken
	}
	if resp.IDToken != "" {
		body["id_token"] = resp.IDToken
	}
	h.Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("token response: %v", err)
	}
}

// clientRequest does what every client-authenticated POST endpoint (/token,
// /revoke, /introspect) starts with: no-store headers, a form body that repeats
// none of params, and client authentication. On failure it has already written
// the OAuth error response and ok is false. CORS is applied for the
// authenticated client's origins.
func (s *Server) clientRequest(w http.ResponseWriter, r *http.Request, params []string) (client store.Client, form url.Values, ok bool) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Add("Vary", "Origin")

	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		tokenError(w, http.StatusBadRequest, service.OAuthErr("invalid_request", "content type must be application/x-www-form-urlencoded"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, service.OAuthErr("invalid_request", "malformed request body"))
		return
	}
	form = r.PostForm // never the URL query: parameters must be in the body
	for _, k := range params {
		if len(form[k]) > 1 {
			tokenError(w, http.StatusBadRequest, service.OAuthErr("invalid_request", "repeated parameter: "+k))
			return
		}
	}

	clientID, secret, usedBasic, err := clientCredentials(r, form)
	if err != nil {
		s.tokenFailure(w, r, err)
		return
	}
	client, err = s.svc.AuthenticateClient(r.Context(), clientID, secret)
	if err != nil {
		if usedBasic {
			h.Set("WWW-Authenticate", `Basic realm="kapu", charset="UTF-8"`)
		}
		s.tokenFailure(w, r, err)
		return
	}
	s.setCORS(w, r, client)
	return client, form, true
}

// revoke is the token revocation endpoint (RFC 7009). It answers 200 whether or
// not the token existed.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	client, form, ok := s.clientRequest(w, r, []string{"token", "token_type_hint", "client_id", "client_secret"})
	if !ok {
		return
	}
	if err := s.svc.RevokeToken(r.Context(), client, form.Get("token")); err != nil {
		s.tokenFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// introspect is the token introspection endpoint (RFC 7662), for confidential
// clients such as resource servers.
func (s *Server) introspect(w http.ResponseWriter, r *http.Request) {
	client, form, ok := s.clientRequest(w, r, []string{"token", "token_type_hint", "client_id", "client_secret"})
	if !ok {
		return
	}
	// Server to server: no CORS, even if clientRequest added a header.
	w.Header().Del("Access-Control-Allow-Origin")
	res, err := s.svc.Introspect(r.Context(), client, form.Get("token"))
	if err != nil {
		s.tokenFailure(w, r, err)
		return
	}
	writeJSON(w, "no-store", res)
}

// clientCredentials extracts the client ID and secret from either HTTP Basic
// (client_secret_basic) or the body (client_secret_post, or just client_id for
// public clients). Using both, or two different IDs, is an invalid_request.
func clientCredentials(r *http.Request, form url.Values) (id, secret string, basic bool, err error) {
	id, secret = form.Get("client_id"), form.Get("client_secret")
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return id, secret, false, nil
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return "", "", false, service.OAuthErr("invalid_request", "unsupported Authorization header")
	}
	if form.Has("client_secret") {
		return "", "", false, service.OAuthErr("invalid_request", "use one client authentication method")
	}
	// RFC 6749 section 2.3.1: both values are form-urlencoded before Basic encoding.
	bid, err1 := url.QueryUnescape(user)
	bsecret, err2 := url.QueryUnescape(pass)
	if err1 != nil || err2 != nil {
		return "", "", true, service.OAuthErr("invalid_client", "client authentication failed")
	}
	if id != "" && id != bid {
		return "", "", false, service.OAuthErr("invalid_request", "client_id does not match the Authorization header")
	}
	return bid, bsecret, true, nil
}

// tokenFailure writes err as an OAuth error: invalid_client is 401, other
// OAuth errors 400, anything else is logged and returned as server_error.
func (s *Server) tokenFailure(w http.ResponseWriter, r *http.Request, err error) {
	var oe *service.OAuthError
	if !errors.As(err, &oe) {
		log.Printf("token endpoint: %v", err)
		tokenError(w, http.StatusInternalServerError, service.OAuthErr("server_error", "internal server error"))
		return
	}
	status := http.StatusBadRequest
	if oe.Code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	tokenError(w, status, oe)
}

func tokenError(w http.ResponseWriter, status int, err error) {
	var oe *service.OAuthError
	if !errors.As(err, &oe) {
		oe = service.OAuthErr("invalid_request", err.Error())
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": oe.Code, "error_description": oe.Desc})
}

// setCORS lets browser apps call /token cross-origin, but only from the
// origin of one of the authenticated client's own redirect URIs.
func (s *Server) setCORS(w http.ResponseWriter, r *http.Request, c store.Client) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	for _, uri := range c.RedirectURIs {
		if originOf(uri) == origin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			return
		}
	}
}

// preflight answers the CORS preflight for /token and /userinfo. It carries no
// client identity, so any origin of any registered redirect URI is accepted
// here; the actual response is then restricted to the authenticated client's
// own origins.
func (s *Server) preflight(methods string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" || origin == "null" || strings.ContainsAny(origin, " ,") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ok, err := s.st.OriginAllowed(r.Context(), origin)
		if err != nil {
			log.Printf("origin lookup: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Methods", methods)
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	}
}

// originOf returns scheme://host[:port] of an absolute URL, or "".
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
