package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"kapu-idp-go/internal/store"
)

// ErrProtected means the resource is built in and cannot be deleted.
var ErrProtected = errors.New("built-in resource")

// The built-in admin resource: the admin API is the first resource server.
const (
	AdminResourceID   = "admin"
	adminAudiencePath = "/admin/api"
)

// AdminAudience returns the `aud` of tokens for the admin API.
func (s *Service) AdminAudience() string { return s.issuer + adminAudiencePath }

var resourceScopeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$`)

// RoleParams is a role of a resource and the scopes and groups it grants.
type RoleParams struct {
	Name   string
	Scopes []string
	Groups []string
}

// CreateResourceParams are the inputs of CreateResource.
type CreateResourceParams struct {
	ID       string
	Name     string // defaults to ID
	Audience string // the `aud` of tokens issued for it; an absolute URI
	Scopes   []string
	Groups   []string // labels released as the `groups` claim, unique per resource
	Roles    []RoleParams
}

// EnsureBuiltinResources creates the admin resource if it does not exist. It
// is idempotent and runs at startup. An existing row keeps its scopes but its
// audience is re-synced, so changing KAPU_ISSUER does not leave a stale value.
func (s *Service) EnsureBuiltinResources(ctx context.Context) error {
	_, err := s.st.CreateResource(ctx, store.Resource{
		ID: AdminResourceID, Name: "Admin API", Audience: s.AdminAudience(), Builtin: true,
		Scopes: []string{scopeAdminConfig, scopeAdminUsers},
	})
	if errors.Is(err, store.ErrConflict) {
		err = s.st.SetResourceAudience(ctx, AdminResourceID, s.AdminAudience())
	}
	if err != nil {
		return fmt.Errorf("admin resource: %w", err)
	}
	return nil
}

// CreateResource validates and stores a resource with its scopes and roles.
func (s *Service) CreateResource(ctx context.Context, p CreateResourceParams) (store.Resource, error) {
	nr, err := s.validateResource(p)
	if err != nil {
		return store.Resource{}, err
	}
	r, err := s.st.CreateResource(ctx, nr)
	if errors.Is(err, store.ErrConflict) {
		return store.Resource{}, fmt.Errorf("resource with that id or audience: %w", ErrConflict)
	}
	return r, err
}

// GetResource returns a resource by ID.
func (s *Service) GetResource(ctx context.Context, id string) (store.Resource, error) {
	r, err := s.st.ResourceByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Resource{}, fmt.Errorf("resource %q: %w", id, ErrNotFound)
	}
	return r, err
}

// ListResources returns all resources.
func (s *Service) ListResources(ctx context.Context) ([]store.Resource, error) {
	return s.st.ListResources(ctx)
}

// DeleteResource removes a resource and, with it, its roles and assignments.
func (s *Service) DeleteResource(ctx context.Context, id string) error {
	if r, err := s.st.ResourceByID(ctx, id); err == nil && !r.Builtin {
		if err := s.checkScopesUnused(ctx, r.Scopes); err != nil {
			return err
		}
	}
	err := s.st.DeleteResource(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("resource %q: %w", id, ErrNotFound)
	case errors.Is(err, store.ErrProtected):
		return fmt.Errorf("resource %q: %w", id, ErrProtected)
	}
	return err
}

// AssignRole gives a user a role on a resource (idempotent).
func (s *Service) AssignRole(ctx context.Context, userID, resourceID, role string) error {
	err := s.st.AssignRole(ctx, userID, resourceID, role)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("user, resource or role: %w", ErrNotFound)
	}
	return err
}

// UnassignRole removes a role from a user.
func (s *Service) UnassignRole(ctx context.Context, userID, resourceID, role string) error {
	err := s.st.UnassignRole(ctx, userID, resourceID, role)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("assignment: %w", ErrNotFound)
	}
	return err
}

// UserRoles returns the roles a user holds on a resource.
func (s *Service) UserRoles(ctx context.Context, userID, resourceID string) ([]string, error) {
	return s.st.UserRoles(ctx, userID, resourceID)
}

// validateAudience requires an absolute URI without fragment or whitespace
// (https, or http for loopback, or a urn:). It must not be the issuer, which
// is the audience of ID tokens and /userinfo, nor the admin API's audience.
func (s *Service) validateAudience(aud string) error {
	if aud == "" || len(aud) > 255 || strings.ContainsAny(aud, "# \t\r\n\\") {
		return invalid("audience must be an absolute URI of at most 255 characters, without fragment or whitespace")
	}
	u, err := url.Parse(aud)
	if err != nil || !u.IsAbs() || u.User != nil {
		return invalid("invalid audience %q: must be an absolute URI", aud)
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return invalid("invalid audience %q: missing host", aud)
		}
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
		default:
			return invalid("invalid audience %q: http is only allowed for localhost", aud)
		}
	case "urn":
	default:
		return invalid("invalid audience %q: scheme must be https or urn", aud)
	}
	if strings.TrimRight(aud, "/") == s.issuer || strings.TrimRight(aud, "/") == s.AdminAudience() {
		return invalid("audience %q is reserved", aud)
	}
	return nil
}

func validateResourceScopes(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, sc := range in {
		if !resourceScopeRE.MatchString(sc) {
			return nil, invalid("invalid scope %q: 1-64 characters, letters, digits, ':', '.', '_' or '-', starting with a letter or digit", sc)
		}
		if knownScopes[sc] {
			return nil, invalid("scope %q is reserved", sc)
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	sort.Strings(out)
	return out, nil
}

// validateGroups checks group names (same rules as role names), drops
// duplicates and sorts.
func validateGroups(in []string) ([]string, error) {
	var out []string
	for _, g := range in {
		if err := validateIdentifier("group name", g); err != nil {
			return nil, err
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out, nil
}

// validateRoles checks role names and that every scope and group a role
// grants is one the resource declares.
func validateRoles(in []RoleParams, declared, declaredGroups []string) ([]store.Role, error) {
	seen := map[string]bool{}
	var out []store.Role
	for _, r := range in {
		if err := validateIdentifier("role name", r.Name); err != nil {
			return nil, err
		}
		if seen[r.Name] {
			return nil, invalid("duplicate role %q", r.Name)
		}
		seen[r.Name] = true
		var scopes []string
		for _, sc := range r.Scopes {
			if !slices.Contains(declared, sc) {
				return nil, invalid("role %q grants scope %q, which the resource does not define", r.Name, sc)
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
		sort.Strings(scopes)
		var groups []string
		for _, g := range r.Groups {
			if !slices.Contains(declaredGroups, g) {
				return nil, invalid("role %q grants group %q, which the resource does not define", r.Name, g)
			}
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
		sort.Strings(groups)
		out = append(out, store.Role{Name: r.Name, Scopes: scopes, Groups: groups})
	}
	return out, nil
}

// ResourceScopes returns the scopes defined by resources (not the admin ones,
// which are not for ordinary clients), sorted.
func (s *Service) ResourceScopes(ctx context.Context) ([]string, error) {
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for sc, o := range owners {
		if o.ResourceID != AdminResourceID {
			out = append(out, sc)
		}
	}
	sort.Strings(out)
	return out, nil
}

// validateResource applies every business rule to p and returns the resource
// to store.
func (s *Service) validateResource(p CreateResourceParams) (store.Resource, error) {
	if err := validateIdentifier("resource id", p.ID); err != nil {
		return store.Resource{}, err
	}
	if p.Name == "" {
		p.Name = p.ID
	}
	if len(p.Name) > 128 {
		return store.Resource{}, invalid("resource name must be at most 128 characters")
	}
	if err := s.validateAudience(p.Audience); err != nil {
		return store.Resource{}, err
	}
	scopes, err := validateResourceScopes(p.Scopes)
	if err != nil {
		return store.Resource{}, err
	}
	groups, err := validateGroups(p.Groups)
	if err != nil {
		return store.Resource{}, err
	}
	roles, err := validateRoles(p.Roles, scopes, groups)
	if err != nil {
		return store.Resource{}, err
	}
	return store.Resource{ID: p.ID, Name: p.Name, Audience: p.Audience, Scopes: scopes, Groups: groups, Roles: roles}, nil
}
