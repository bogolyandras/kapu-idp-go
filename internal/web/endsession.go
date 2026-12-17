package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"kapu-idp-go/internal/store"
)

// endSessionParams are the OIDC RP-Initiated Logout 1.0 parameters.
var endSessionParams = []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"}

// endSession is the RP-initiated logout endpoint (OIDC RP-Initiated Logout 1.0).
// A GET (or a POST from the relying party) validates the request and asks the
// user to confirm, so a third-party page cannot sign people out silently. The
// confirmation POST validates everything again, ends the session and redirects
// to post_logout_redirect_uri, which must be registered for the client (exact
// match) and needs an id_token_hint or client_id to say whose it is.
func (s *Server) endSession(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.logoutErrorPage(w, r)
		return
	}
	for _, k := range endSessionParams {
		if len(r.Form[k]) > 1 {
			s.logoutErrorPage(w, r)
			return
		}
	}
	confirmed := r.Method == http.MethodPost && r.PostForm.Get("confirm") == "1"
	if confirmed && !s.csrfValid(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	hint, redirect, state := r.Form.Get("id_token_hint"), r.Form.Get("post_logout_redirect_uri"), r.Form.Get("state")
	target, ok := s.logoutTarget(w, r, hint, r.Form.Get("client_id"), redirect)
	if !ok {
		return
	}

	_, sessionID := s.currentUser(r)
	if !confirmed && sessionID != "" {
		s.render(w, r, http.StatusOK, logoutTmpl, map[string]any{
			"CSRF": s.csrfToken(w, r), "Hint": hint, "ClientID": r.Form.Get("client_id"),
			"Redirect": redirect, "State": state,
		})
		return
	}
	if sessionID != "" {
		if err := s.st.DeleteSession(r.Context(), sessionID); err != nil {
			s.serverError(w, r, "delete session", err)
			return
		}
	}
	s.setCookie(w, sessionCookie, "", time.Time{})
	s.newCSRF(w)
	if target == nil {
		s.render(w, r, http.StatusOK, signedOutTmpl, nil)
		return
	}
	if state != "" {
		q := target.Query()
		q.Set("state", state)
		target.RawQuery = q.Encode()
	}
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

// logoutTarget validates the client-identifying parameters of a logout request.
// It returns the URL to redirect to afterwards (nil if none was requested). On
// failure it has written an error page and ok is false: an unregistered
// post_logout_redirect_uri is never redirected to.
func (s *Server) logoutTarget(w http.ResponseWriter, r *http.Request, hint, clientID, redirect string) (target *url.URL, ok bool) {
	if hint != "" {
		h, err := s.svc.VerifyIDTokenHint(r.Context(), hint)
		if err != nil || (clientID != "" && clientID != h.ClientID) {
			s.logoutErrorPage(w, r)
			return nil, false
		}
		clientID = h.ClientID
	}
	if redirect == "" {
		return nil, true
	}
	if clientID == "" {
		s.logoutErrorPage(w, r)
		return nil, false
	}
	c, err := s.st.ClientByID(r.Context(), clientID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.logoutErrorPage(w, r)
		return nil, false
	case err != nil:
		s.serverError(w, r, "logout client lookup", err)
		return nil, false
	}
	u, perr := url.Parse(redirect)
	if !slices.Contains(c.PostLogoutRedirectURIs, redirect) || perr != nil {
		s.logoutErrorPage(w, r)
		return nil, false
	}
	return u, true
}

func (s *Server) logoutErrorPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusBadRequest, errorTmpl, map[string]any{
		"Message": "This sign-out request is invalid: the token is not valid or the redirect address is not registered.",
	})
}
