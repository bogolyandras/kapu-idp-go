// Package admin is the admin REST API (/admin/api/v1). It is a resource
// server for the IdP's own access tokens: every route needs a bearer token
// issued for the admin audience and carrying the right admin scope.
//
//	admin:config  clients and resources (automation, e.g. Terraform)
//	admin:users   users, passwords and role assignments (the admin web app)
//
// Resources and their roles may be read with either scope, so the admin app
// can offer them when assigning roles.
package admin

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"slices"
	"strings"

	"kapu-idp-go/internal/service"
)

// Prefix is the path every route lives under.
const Prefix = "/admin/api/v1"

type api struct{ svc *service.Service }

// NewHandler returns the admin API handler. It is meant to be mounted so that
// it receives the full request path (it routes on Prefix itself).
func NewHandler(svc *service.Service) http.Handler {
	a := &api{svc: svc}
	mux := http.NewServeMux()
	cfg := []string{service.ScopeAdminConfig}
	both := []string{service.ScopeAdminConfig, service.ScopeAdminUsers}
	usr := []string{service.ScopeAdminUsers}

	mux.HandleFunc("OPTIONS "+Prefix+"/", a.preflight)

	mux.HandleFunc("GET "+Prefix+"/clients", a.route(cfg, a.listClients))
	mux.HandleFunc("GET "+Prefix+"/clients/{id}", a.route(cfg, a.getClient))
	mux.HandleFunc("PUT "+Prefix+"/clients/{id}", a.route(cfg, a.putClient))
	mux.HandleFunc("DELETE "+Prefix+"/clients/{id}", a.route(cfg, a.deleteClient))
	mux.HandleFunc("POST "+Prefix+"/clients/{id}/secret", a.route(cfg, a.rotateSecret))

	mux.HandleFunc("GET "+Prefix+"/resources", a.route(both, a.listResources))
	mux.HandleFunc("GET "+Prefix+"/resources/{id}", a.route(both, a.getResource))
	mux.HandleFunc("PUT "+Prefix+"/resources/{id}", a.route(cfg, a.putResource))
	mux.HandleFunc("DELETE "+Prefix+"/resources/{id}", a.route(cfg, a.deleteResource))

	mux.HandleFunc("GET "+Prefix+"/users", a.route(usr, a.listUsers))
	mux.HandleFunc("POST "+Prefix+"/users", a.route(usr, a.createUser))
	mux.HandleFunc("GET "+Prefix+"/users/{id}", a.route(usr, a.getUser))
	mux.HandleFunc("DELETE "+Prefix+"/users/{id}", a.route(usr, a.deleteUser))
	mux.HandleFunc("PUT "+Prefix+"/users/{id}/password", a.route(usr, a.resetPassword))
	mux.HandleFunc("GET "+Prefix+"/users/{id}/roles", a.route(usr, a.listRoles))
	mux.HandleFunc("GET "+Prefix+"/users/{id}/groups", a.route(usr, a.listGroups))
	mux.HandleFunc("PUT "+Prefix+"/users/{id}/roles/{resource}/{role}", a.route(usr, a.assignRole))
	mux.HandleFunc("DELETE "+Prefix+"/users/{id}/roles/{resource}/{role}", a.route(usr, a.unassignRole))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Add("Vary", "Origin")
		mux.ServeHTTP(w, r)
	})
}

// route authenticates the request and requires one of scopes.
func (a *api) route(scopes []string, next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "unauthorized", "a bearer token is required")
			return
		}
		p, err := a.svc.AuthenticateAdmin(r.Context(), strings.TrimSpace(token))
		if errors.Is(err, service.ErrInvalidToken) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid or expired")
			return
		}
		if err != nil {
			log.Printf("admin auth: %v", err)
			writeError(w, http.StatusInternalServerError, "server_error", "internal server error")
			return
		}
		a.cors(w, r, p.ClientID)
		if !slices.ContainsFunc(scopes, p.Has) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+strings.Join(scopes, " ")+`"`)
			writeError(w, http.StatusForbidden, "insufficient_scope", "this route needs the scope "+strings.Join(scopes, " or "))
			return
		}
		next(w, r)
	}
}

// cors lets browser code served from one of the token's client's own redirect
// URI origins read the response. No credentials are involved (bearer header).
func (a *api) cors(w http.ResponseWriter, r *http.Request, clientID string) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	origins, err := a.svc.ClientOrigins(r.Context(), clientID)
	if err == nil && slices.Contains(origins, origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

// preflight answers CORS preflights. They carry no token, so any origin of a
// registered redirect URI passes; the real response is restricted per client.
func (a *api) preflight(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" || strings.ContainsAny(origin, " ,") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ok, err := a.svc.OriginAllowed(r.Context(), origin)
	if err != nil {
		log.Printf("admin origin lookup: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("admin response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// fail maps a service error to a response. Unexpected errors are logged and
// reported generically.
func fail(w http.ResponseWriter, err error) {
	var ve *service.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, "invalid_request", ve.Msg)
	case errors.Is(err, service.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, service.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, service.ErrProtected):
		writeError(w, http.StatusForbidden, "protected", err.Error())
	default:
		log.Printf("admin api: %v", err)
		writeError(w, http.StatusInternalServerError, "server_error", "internal server error")
	}
}

// decode reads a JSON object body, rejecting unknown fields (so a request
// that sets e.g. is_admin fails instead of being silently ignored) and
// trailing data.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_request", "content type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body: "+err.Error())
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "unexpected data after the JSON body")
		return false
	}
	return true
}
