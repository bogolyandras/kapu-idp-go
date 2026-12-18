package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"kapu-idp-go/internal/store"
)

// scopeAudience returns the audience of the resource that defines sc. The
// admin scopes belong to the built-in admin resource and map to its audience
// without a database lookup, so the admin audience always follows KAPU_ISSUER.
func (s *Service) scopeAudience(owners map[string]store.ScopeOwner, sc string) (string, bool) {
	if sc == scopeAdminConfig || sc == scopeAdminUsers {
		return s.AdminAudience(), true
	}
	o, ok := owners[sc]
	return o.Audience, ok
}

// tokenAudience derives the `aud` of an access token from its scopes. A token
// is for at most one resource. With the openid scope the issuer is added, so
// the same token also works at /userinfo. It returns a string for a single
// audience and a slice for two.
func (s *Service) tokenAudience(ctx context.Context, scopes []string) (any, error) {
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return nil, err
	}
	var aud []string
	for _, sc := range scopes {
		if a, ok := s.scopeAudience(owners, sc); ok && !slices.Contains(aud, a) {
			aud = append(aud, a)
		}
	}
	if len(aud) > 1 {
		return nil, errors.New("scopes span more than one resource")
	}
	if len(aud) == 0 || slices.Contains(scopes, "openid") {
		aud = append(aud, s.issuer)
	}
	if len(aud) == 1 {
		return aud[0], nil
	}
	return aud, nil
}

// userHolds reports whether the user may hold scope sc: admin:users needs an
// admin user, a resource scope needs a role that grants it, and the standard
// OIDC scopes need nothing.
func (s *Service) userHolds(ctx context.Context, owners map[string]store.ScopeOwner, u store.User, sc string, cache map[string][]string) (bool, error) {
	if sc == scopeAdminUsers {
		return u.IsAdmin, nil
	}
	o, ok := owners[sc]
	if !ok {
		return true, nil
	}
	granted, ok := cache[o.ResourceID]
	if !ok {
		var err error
		if granted, err = s.st.UserScopes(ctx, u.ID, o.ResourceID); err != nil {
			return false, fmt.Errorf("user scopes: %w", err)
		}
		cache[o.ResourceID] = granted
	}
	return slices.Contains(granted, sc), nil
}

// userGroups returns the groups to release as the `groups` claim: those of the
// user's roles on the one resource the scopes belong to. It needs the openid and
// groups scopes and a scope of a resource (the built-in admin resource has no
// groups); otherwise it returns nil, and so does a user with no groups.
func (s *Service) userGroups(ctx context.Context, userID string, scopes []string) ([]string, error) {
	if userID == "" || !slices.Contains(scopes, "openid") || !slices.Contains(scopes, scopeGroups) {
		return nil, nil
	}
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return nil, err
	}
	for _, sc := range scopes {
		if o, ok := owners[sc]; ok && o.ResourceID != AdminResourceID {
			return s.st.UserGroups(ctx, userID, o.ResourceID)
		}
	}
	return nil, nil
}

// userMayHold reports whether the user still holds every scope in scopes. Used
// on refresh, where a lost role or admin flag must end the grant.
func (s *Service) userMayHold(ctx context.Context, u store.User, scopes []string) (bool, error) {
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return false, err
	}
	cache := map[string][]string{}
	for _, sc := range scopes {
		ok, err := s.userHolds(ctx, owners, u, sc, cache)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// AuthorizeScopes checks the scopes requested at /authorize: openid is
// required, all must be allowed for the client, they must belong to at most
// one resource, and the user must hold them (admin:users needs an admin,
// a resource scope needs a role that grants it). admin:config is never issued
// to a user. Pass a nil user to check before login: the user-dependent rules
// are then skipped and must be repeated once the user is known. It returns the
// scopes de-duplicated and sorted. A non-ErrInvalidScope error is a failure of
// the server, not of the request.
func (s *Service) AuthorizeScopes(ctx context.Context, c store.Client, user *store.User, requested string) ([]string, error) {
	owners, err := s.st.ScopeOwners(ctx)
	if err != nil {
		return nil, err
	}
	var out, audiences []string
	cache := map[string][]string{}
	for sc := range strings.FieldsSeq(requested) {
		if !slices.Contains(c.Scopes, sc) || sc == scopeAdminConfig {
			return nil, ErrInvalidScope
		}
		if a, ok := s.scopeAudience(owners, sc); ok && !slices.Contains(audiences, a) {
			audiences = append(audiences, a)
		}
		if user != nil {
			ok, err := s.userHolds(ctx, owners, *user, sc, cache)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, ErrInvalidScope
			}
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	if len(audiences) > 1 || !slices.Contains(out, "openid") {
		return nil, ErrInvalidScope
	}
	slices.Sort(out)
	return out, nil
}
