package web

import (
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/service"
)

const (
	sessionCookie = "kapu_session"
	csrfCookie    = "kapu_csrf"
	sessionTTL    = 12 * time.Hour
	maxFormBytes  = 16 << 10

	// Failed-login limits per window: per client IP and per username.
	ipFailLimit   = 10
	userFailLimit = 20
	failWindow    = 15 * time.Minute
)

// cookieName adds the __Host- prefix on https, which stops other subdomains
// from overwriting the cookie.
func (s *Server) cookieName(base string) string {
	if s.secureCookies {
		return "__Host-" + base
	}
	return base
}

func (s *Server) setCookie(w http.ResponseWriter, base, value string, expires time.Time) {
	c := &http.Cookie{
		Name:     s.cookieName(base),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
	}
	if value == "" {
		c.MaxAge = -1
	} else if !expires.IsZero() {
		c.Expires = expires
	}
	http.SetCookie(w, c)
}

// csrfToken returns the request's CSRF token, issuing a new one (cookie) if
// the client has none. Forms embed it; POST handlers compare it with the cookie.
func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.cookieName(csrfCookie)); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	return s.newCSRF(w)
}

func (s *Server) newCSRF(w http.ResponseWriter) string {
	tok, err := crypto.RandomToken(32)
	if err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	s.setCookie(w, csrfCookie, tok, time.Time{})
	return tok
}

func (s *Server) csrfValid(r *http.Request) bool {
	c, err := r.Cookie(s.cookieName(csrfCookie))
	if err != nil || len(c.Value) != 43 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) == 1
}

// safeNext only lets a post-login redirect target through if it is a
// same-site path, so /login cannot be turned into an open redirect.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	// reauth=1 (set by /authorize for prompt=login and max_age) shows the form
	// even though a session exists.
	if u, _ := s.currentUser(r); u != nil && r.URL.Query().Get("reauth") != "1" {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, loginTmpl, map[string]any{
		"CSRF": s.csrfToken(w, r), "Next": safeNext(r.URL.Query().Get("next")),
	})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.csrfValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	username := r.PostFormValue("username")
	next := safeNext(r.PostFormValue("next"))
	ipKey := "ip:" + s.clientIP(r)
	userKey := "user:" + strings.ToLower(username)
	if s.limiter.blocked(ipKey, ipFailLimit) || s.limiter.blocked(userKey, userFailLimit) {
		w.Header().Set("Retry-After", strconv.Itoa(int(failWindow.Seconds())))
		s.render(w, r, http.StatusTooManyRequests, loginTmpl, map[string]any{
			"CSRF": s.csrfToken(w, r), "Next": next, "Error": "Too many failed attempts. Try again later.",
		})
		return
	}

	user, err := s.svc.Authenticate(r.Context(), username, r.PostFormValue("password"))
	if errors.Is(err, service.ErrInvalidCredentials) {
		s.limiter.fail(ipKey)
		s.limiter.fail(userKey)
		s.render(w, r, http.StatusUnauthorized, loginTmpl, map[string]any{
			"CSRF": s.csrfToken(w, r), "Next": next, "Error": "Invalid username or password.",
		})
		return
	}
	if err != nil {
		s.serverError(w, r, "authenticate", err)
		return
	}

	// Always start a fresh session on login (prevents session fixation).
	if _, old := s.currentUser(r); old != "" {
		if err := s.st.DeleteSession(r.Context(), old); err != nil {
			log.Printf("delete old session: %v", err)
		}
	}
	id, exp, err := s.st.CreateSession(r.Context(), user.ID, sessionTTL)
	if err != nil {
		s.serverError(w, r, "create session", err)
		return
	}
	s.setCookie(w, sessionCookie, id, exp)
	s.newCSRF(w)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil || !s.csrfValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if _, id := s.currentUser(r); id != "" {
		if err := s.st.DeleteSession(r.Context(), id); err != nil {
			s.serverError(w, r, "delete session", err)
			return
		}
	}
	s.setCookie(w, sessionCookie, "", time.Time{})
	s.newCSRF(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// clientIP is the address of the client. It is the TCP peer, unless the peer is
// a trusted proxy: then X-Forwarded-For is read from the right, skipping
// trusted proxies, and the first other address is the client. Everything left
// of that was written by the client or by untrusted hops, so it is ignored. A
// header that is missing or malformed gives the proxy's own address.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.isTrustedProxy(peer) {
		return peer.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if a = a.Unmap(); !s.isTrustedProxy(a) {
			return a.String()
		}
	}
	return peer.String()
}

func (s *Server) isTrustedProxy(a netip.Addr) bool {
	for _, p := range s.trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
