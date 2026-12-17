// Package web contains the HTTP handlers.
package web

import (
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/netip"
	"time"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

// Server holds the handler dependencies.
type Server struct {
	st  *store.Store
	svc *service.Service
	// secureCookies sets the Secure flag (and the __Host- cookie prefix);
	// true whenever the issuer is https.
	secureCookies bool
	limiter       *limiter
	// trustedProxies are the proxies whose X-Forwarded-For is believed.
	trustedProxies []netip.Prefix
}

// Option configures NewHandler.
type Option func(*Server)

// WithTrustedProxies makes the handler read the client address from
// X-Forwarded-For when the connection comes from one of proxies.
func WithTrustedProxies(proxies []netip.Prefix) Option {
	return func(s *Server) { s.trustedProxies = proxies }
}

// NewHandler returns the root HTTP handler.
func NewHandler(st *store.Store, svc *service.Service, secureCookies bool, opts ...Option) http.Handler {
	s := &Server{st: st, svc: svc, secureCookies: secureCookies, limiter: newLimiter()}
	for _, o := range opts {
		o(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /end_session", s.endSession)
	mux.HandleFunc("POST /end_session", s.endSession)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("OPTIONS /token", s.preflight("POST"))
	mux.HandleFunc("POST /revoke", s.revoke)
	mux.HandleFunc("OPTIONS /revoke", s.preflight("POST"))
	mux.HandleFunc("POST /introspect", s.introspect)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /jwks", s.jwks)
	mux.HandleFunc("GET /userinfo", s.userinfo)
	mux.HandleFunc("POST /userinfo", s.userinfo)
	mux.HandleFunc("OPTIONS /userinfo", s.preflight("GET, POST"))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := s.st.Ping(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, `{"status":"unavailable"}`)
		return
	}
	fmt.Fprintln(w, `{"status":"ok"}`)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	user, _ := s.currentUser(r)
	s.render(w, r, http.StatusOK, homeTmpl, map[string]any{"User": user, "CSRF": s.csrfToken(w, r)})
}

// currentUser returns the user of the request's live session, if any.
func (s *Server) currentUser(r *http.Request) (*store.User, string) {
	u, id, _ := s.currentSession(r)
	return u, id
}

// currentSession is currentUser plus the time the user authenticated.
func (s *Server) currentSession(r *http.Request) (*store.User, string, time.Time) {
	c, err := r.Cookie(s.cookieName(sessionCookie))
	if err != nil || c.Value == "" {
		return nil, "", time.Time{}
	}
	u, authTime, err := s.st.SessionUserAuth(r.Context(), c.Value)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			log.Printf("session lookup: %v", err)
		}
		return nil, "", time.Time{}
	}
	return &u, c.Value, authTime
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, t *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, what string, err error) {
	log.Printf("%s: %v", what, err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
