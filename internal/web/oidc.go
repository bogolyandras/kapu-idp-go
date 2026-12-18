package web

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

// writeJSON writes v as a JSON response with the given Cache-Control.
func writeJSON(w http.ResponseWriter, cache string, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", cache)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

// publicCORS allows any origin to read public metadata (discovery, JWKS), as
// browser OIDC libraries fetch it cross-origin. It carries no credentials.
func publicCORS(w http.ResponseWriter) { w.Header().Set("Access-Control-Allow-Origin", "*") }

// discovery serves the OpenID Provider Metadata (OpenID Connect Discovery 1.0).
func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	iss := s.svc.Issuer()
	scopes := []string{"openid", "profile", "email", "groups", "offline_access"}
	resScopes, err := s.svc.ResourceScopes(r.Context())
	if err != nil {
		s.serverError(w, r, "discovery scopes", err)
		return
	}
	scopes = append(scopes, resScopes...)
	publicCORS(w)
	writeJSON(w, "public, max-age=3600", map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"userinfo_endpoint":                     iss + "/userinfo",
		"end_session_endpoint":                  iss + "/end_session",
		"revocation_endpoint":                   iss + "/revoke",
		"introspection_endpoint":                iss + "/introspect",
		"jwks_uri":                              iss + "/jwks",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{service.SigningAlg},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      scopes,
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username", "email", "groups"},
	})
}

// jwks serves the public signing keys (RFC 7517).
func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	keys, err := s.svc.JWKS(r.Context())
	if err != nil {
		s.serverError(w, r, "jwks", err)
		return
	}
	publicCORS(w)
	writeJSON(w, "public, max-age=300", map[string]any{"keys": keys})
}

// userinfo returns claims about the user an access token was issued to (OIDC
// Core section 5.3). The token must be a Bearer header: never a query or form
// parameter, which would end up in logs.
func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Add("Vary", "Origin")

	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		h.Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	info, err := s.svc.UserInfo(r.Context(), strings.TrimSpace(token))
	if errors.Is(err, service.ErrInvalidToken) {
		h.Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		s.serverError(w, r, "userinfo", err)
		return
	}
	// A browser app may read the response from its own origin only.
	switch client, err := s.st.ClientByID(r.Context(), info.ClientID); {
	case err == nil:
		s.setCORS(w, r, client)
	case !errors.Is(err, store.ErrNotFound):
		s.serverError(w, r, "userinfo client lookup", err)
		return
	}

	claims := map[string]any{"sub": info.User.ID}
	if slices.Contains(info.Scopes, "profile") {
		claims["preferred_username"] = info.User.Username
	}
	if slices.Contains(info.Scopes, "email") {
		claims["email"] = info.User.Email
	}
	if len(info.Groups) > 0 {
		claims["groups"] = info.Groups
	}
	writeJSON(w, "no-store", claims)
}
