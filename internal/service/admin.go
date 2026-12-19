package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

// validateClient applies every business rule to p and returns the client to
// store, without a secret.
func (s *Service) validateClient(ctx context.Context, p CreateClientParams) (store.Client, error) {
	if err := validateIdentifier("client id", p.ID); err != nil {
		return store.Client{}, err
	}
	if p.Name == "" {
		p.Name = p.ID
	}
	if len(p.Name) > 128 {
		return store.Client{}, invalid("client name must be at most 128 characters")
	}
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return store.Client{}, err
	}
	scopes, err := validateScopes(p.Scopes, p.Confidential, func(sc string) bool { _, ok := owners[sc]; return ok })
	if err != nil {
		return store.Client{}, err
	}
	// client_credentials can issue admin:config and the scopes of resources
	// (but not admin:users, which belongs to an admin user).
	isMachine := func(sc string) bool {
		if sc == scopeAdminConfig {
			return true
		}
		_, ok := owners[sc]
		return ok && sc != scopeAdminUsers
	}
	grants, err := validateGrants(p.GrantTypes, scopes, p.Confidential, isMachine)
	if err != nil {
		return store.Client{}, err
	}
	var uris, logoutURIs []string
	if slices.Contains(grants, GrantAuthorizationCode) { // clients without that grant have no browser flow
		if uris, err = validateRedirectURIs(p.RedirectURIs); err != nil {
			return store.Client{}, err
		}
		if len(p.PostLogoutRedirectURIs) > 0 {
			if logoutURIs, err = validateRedirectURIs(p.PostLogoutRedirectURIs); err != nil {
				return store.Client{}, err
			}
		}
	} else if len(p.RedirectURIs) > 0 || len(p.PostLogoutRedirectURIs) > 0 {
		return store.Client{}, invalid("a client without the authorization_code grant must not have redirect URIs")
	}
	if p.SigningAlg != "" && !ValidSigningAlg(p.SigningAlg) {
		return store.Client{}, invalid("signing_alg must be one of %s", strings.Join(SupportedAlgs, ", "))
	}
	return store.Client{ID: p.ID, Name: p.Name, Scopes: scopes, GrantTypes: grants, RedirectURIs: uris, PostLogoutRedirectURIs: logoutURIs, SigningAlg: p.SigningAlg}, nil
}

// GetClient returns a client by ID.
func (s *Service) GetClient(ctx context.Context, id string) (store.Client, error) {
	c, err := s.st.ClientByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Client{}, fmt.Errorf("client %q: %w", id, ErrNotFound)
	}
	return c, err
}

// PutClient creates the client, or replaces its settings if it exists
// (idempotent PUT semantics). A client's type cannot change: p.Confidential
// must match the existing one, or the client must be deleted and recreated. The
// secret of an existing client is kept. For a new confidential client the
// generated secret is returned once.
//
// The API never gives a client the admin:config scope that it does not already
// have: that scope is full control of clients and resources, so only the CLI
// (an operator where the database lives) hands it out. Otherwise a client
// created through the API could be made an admin.
func (s *Service) PutClient(ctx context.Context, p CreateClientParams) (c store.Client, secret string, created bool, err error) {
	old, err := s.st.ClientByID(ctx, p.ID)
	if errors.Is(err, store.ErrNotFound) {
		if slices.Contains(p.Scopes, scopeAdminConfig) {
			return store.Client{}, "", false, invalid("the %s scope can only be given to a client with the CLI", scopeAdminConfig)
		}
		c, secret, err = s.CreateClient(ctx, p)
		return c, secret, err == nil, err
	}
	if err != nil {
		return store.Client{}, "", false, err
	}
	if p.Confidential == old.Public() {
		return store.Client{}, "", false, invalid("the type of client %q (confidential or public) cannot be changed", p.ID)
	}
	if slices.Contains(p.Scopes, scopeAdminConfig) && !slices.Contains(old.Scopes, scopeAdminConfig) {
		return store.Client{}, "", false, invalid("the %s scope can only be given to a client with the CLI", scopeAdminConfig)
	}
	nc, err := s.validateClient(ctx, p)
	if err != nil {
		return store.Client{}, "", false, err
	}
	c, err = s.st.UpdateClient(ctx, nc)
	if errors.Is(err, store.ErrNotFound) { // deleted concurrently
		return store.Client{}, "", false, fmt.Errorf("client %q: %w", p.ID, ErrNotFound)
	}
	return c, "", false, err
}

// RotateClientSecret replaces the secret of a confidential client and returns
// the new one, which is shown once. The old secret stops working at once.
func (s *Service) RotateClientSecret(ctx context.Context, id string) (string, error) {
	secret, err := crypto.RandomToken(32)
	if err != nil {
		return "", err
	}
	err = s.st.SetClientSecretHash(ctx, id, crypto.HashToken(secret))
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("confidential client %q: %w", id, ErrNotFound)
	}
	return secret, err
}

// PutResource creates the resource, or replaces its definition if it exists
// (idempotent PUT semantics). The built-in resource cannot be replaced. A scope
// that a client may still request cannot be removed. Dropping a role removes
// it from the users who hold it.
func (s *Service) PutResource(ctx context.Context, p CreateResourceParams) (r store.Resource, created bool, err error) {
	old, err := s.st.ResourceByID(ctx, p.ID)
	if errors.Is(err, store.ErrNotFound) {
		r, err = s.CreateResource(ctx, p)
		return r, err == nil, err
	}
	if err != nil {
		return store.Resource{}, false, err
	}
	if old.Builtin {
		return store.Resource{}, false, fmt.Errorf("resource %q: %w", p.ID, ErrProtected)
	}
	nr, err := s.validateResource(p)
	if err != nil {
		return store.Resource{}, false, err
	}
	var removed []string
	for _, sc := range old.Scopes {
		if !slices.Contains(nr.Scopes, sc) {
			removed = append(removed, sc)
		}
	}
	if err := s.checkScopesUnused(ctx, removed); err != nil {
		return store.Resource{}, false, err
	}
	r, err = s.st.ReplaceResource(ctx, nr)
	switch {
	case errors.Is(err, store.ErrConflict):
		return store.Resource{}, false, fmt.Errorf("audience or scope of resource %q: %w", p.ID, ErrConflict)
	case errors.Is(err, store.ErrNotFound):
		return store.Resource{}, false, fmt.Errorf("resource %q: %w", p.ID, ErrNotFound)
	case errors.Is(err, store.ErrProtected):
		return store.Resource{}, false, fmt.Errorf("resource %q: %w", p.ID, ErrProtected)
	}
	return r, false, err
}

// checkScopesUnused fails if a client may still request any of scopes.
// Without this, a removed scope would be treated as a plain OIDC scope.
func (s *Service) checkScopesUnused(ctx context.Context, scopes []string) error {
	if len(scopes) == 0 {
		return nil
	}
	clients, err := s.st.ListClients(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		for _, sc := range scopes {
			if slices.Contains(c.Scopes, sc) {
				return invalid("scope %q is still allowed for client %q: remove it from the client first", sc, c.ID)
			}
		}
	}
	return nil
}

// ListUsers returns all users.
func (s *Service) ListUsers(ctx context.Context) ([]store.User, error) { return s.st.ListUsers(ctx) }

// GetUser returns a user by ID.
func (s *Service) GetUser(ctx context.Context, id string) (store.User, error) {
	u, err := s.st.UserByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.User{}, fmt.Errorf("user: %w", ErrNotFound)
	}
	return u, err
}

// DeleteUser removes a non-admin user. Admins are managed with the CLI where
// the database lives, so that the admin API can never remove the last one.
func (s *Service) DeleteUser(ctx context.Context, id string) error {
	u, err := s.GetUser(ctx, id)
	if err != nil {
		return err
	}
	if u.IsAdmin {
		return fmt.Errorf("admin users cannot be deleted through the API: %w", ErrProtected)
	}
	if err := s.st.DeleteUser(ctx, id); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("user: %w", ErrNotFound)
	} else {
		return err
	}
}

// ResetPassword sets a new password and ends the user's sessions, pending auth
// codes and refresh tokens. Access tokens already issued live out their short
// lifetime.
func (s *Service) ResetPassword(ctx context.Context, id, password string) error {
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	if err := s.st.UpdatePassword(ctx, id, hash); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("user: %w", ErrNotFound)
	} else {
		return err
	}
}

// UserAssignments returns every role a user holds, across resources.
func (s *Service) UserAssignments(ctx context.Context, userID string) ([]store.Assignment, error) {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	return s.st.UserAssignments(ctx, userID)
}

// UserGroups returns the groups a user holds through their roles, across resources.
func (s *Service) UserGroups(ctx context.Context, userID string) ([]store.GroupAssignment, error) {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	return s.st.UserGroupAssignments(ctx, userID)
}

// AdminPrincipal is the caller of an admin API request, from a verified token.
type AdminPrincipal struct {
	ClientID string
	Subject  string // user ID; empty for machine tokens
	Scopes   []string
}

// Has reports whether the token carries scope.
func (p AdminPrincipal) Has(scope string) bool { return slices.Contains(p.Scopes, scope) }

// Admin scope names, for the admin API's per-route checks.
const (
	ScopeAdminConfig = scopeAdminConfig
	ScopeAdminUsers  = scopeAdminUsers
)

// AuthenticateAdmin verifies a bearer token for the admin API: signature,
// issuer, expiry and the admin audience, then that it carries an admin scope
// and still means something. A token for admin:users must belong to a user who
// is still an admin, and a token for admin:config to a client that still exists
// and may still request it, so deleting either takes effect at once rather than
// when the token expires. Every failure is ErrInvalidToken.
func (s *Service) AuthenticateAdmin(ctx context.Context, raw string) (AdminPrincipal, error) {
	c, err := s.VerifyAccessTokenFor(ctx, raw, s.AdminAudience())
	if err != nil {
		return AdminPrincipal{}, err
	}
	p := AdminPrincipal{ClientID: c.ClientID, Subject: c.Subject}
	for _, sc := range c.Scopes {
		if sc == scopeAdminConfig || sc == scopeAdminUsers {
			p.Scopes = append(p.Scopes, sc)
		}
	}
	if len(p.Scopes) == 0 {
		return AdminPrincipal{}, ErrInvalidToken
	}
	client, err := s.st.ClientByID(ctx, c.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		return AdminPrincipal{}, ErrInvalidToken
	}
	if err != nil {
		return AdminPrincipal{}, err
	}
	for _, sc := range p.Scopes {
		if !slices.Contains(client.Scopes, sc) {
			return AdminPrincipal{}, ErrInvalidToken
		}
	}
	// admin:config is only for machines, admin:users only for admin users.
	if p.Has(scopeAdminConfig) && p.Subject != "" {
		return AdminPrincipal{}, ErrInvalidToken
	}
	if p.Has(scopeAdminUsers) {
		if p.Subject == "" {
			return AdminPrincipal{}, ErrInvalidToken
		}
		u, err := s.st.UserByID(ctx, p.Subject)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !u.IsAdmin) {
			return AdminPrincipal{}, ErrInvalidToken
		}
		if err != nil {
			return AdminPrincipal{}, err
		}
	}
	return p, nil
}

// ClientOrigins returns the origins (scheme://host[:port]) of a client's
// redirect URIs, the only origins whose browser code may read admin API
// responses for that client's tokens.
func (s *Service) ClientOrigins(ctx context.Context, clientID string) ([]string, error) {
	c, err := s.st.ClientByID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, uri := range c.RedirectURIs {
		if u, err := url.Parse(uri); err == nil && u.Scheme != "" && u.Host != "" {
			if o := u.Scheme + "://" + u.Host; !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// OriginAllowed reports whether origin is that of any registered redirect URI
// (used to answer CORS preflights).
func (s *Service) OriginAllowed(ctx context.Context, origin string) (bool, error) {
	return s.st.OriginAllowed(ctx, origin)
}
