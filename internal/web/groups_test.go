package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"kapu-idp-go/internal/service"
)

// groupsEnv extends resourceEnv: billing and crm both define a group "admin"
// (names are only unique per resource), bob is admin on billing and plain
// viewer on crm, and client "gapp" may request the groups scope.
func newGroupsEnv(t *testing.T) *resourceEnv {
	t.Helper()
	ctx := context.Background()
	e := newResourceEnv(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := e.svc.PutResource(ctx, service.CreateResourceParams{
		ID: "billing", Audience: billingAud, Scopes: []string{"billing:read", "billing:write"},
		Groups: []string{"admin", "user"},
		Roles: []service.RoleParams{
			{Name: "viewer", Scopes: []string{"billing:read"}, Groups: []string{"user"}},
			{Name: "boss", Scopes: []string{"billing:read"}, Groups: []string{"admin", "user"}},
		},
	})
	must(err)
	_, _, err = e.svc.PutResource(ctx, service.CreateResourceParams{
		ID: "crm", Audience: "https://crm.example.com", Scopes: []string{"crm:read"},
		Groups: []string{"admin"},
		Roles: []service.RoleParams{
			{Name: "viewer", Scopes: []string{"crm:read"}},
			{Name: "boss", Scopes: []string{"crm:read"}, Groups: []string{"admin"}},
		},
	})
	must(err)
	_, _, err = e.svc.CreateClient(ctx, service.CreateClientParams{
		ID: "gapp", RedirectURIs: []string{testRedirect},
		Scopes: []string{"openid", "groups", "offline_access", "billing:read", "crm:read"},
	})
	must(err)
	must(e.svc.AssignRole(ctx, e.bob, "billing", "boss"))
	return e
}

func (e *resourceEnv) gappCode(t *testing.T, user, scope string) string {
	t.Helper()
	j := jar{}
	login(t, e.h, j, user, testPassword)
	q := location(t, j.do(e.h, "GET", authzQuery(url.Values{"client_id": {"gapp"}, "scope": {scope}}), nil)).Query()
	if q.Get("code") == "" {
		t.Fatalf("authorize %q %q: %v", user, scope, q)
	}
	return q.Get("code")
}

func (e *resourceEnv) gappExchange(t *testing.T, code string) map[string]any {
	t.Helper()
	return e.token(t, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"gapp"}, "code": {code},
		"redirect_uri": {testRedirect}, "code_verifier": {testVerifier},
	})
}

func idTokenGroups(t *testing.T, resp map[string]any) (groups []string, present bool) {
	t.Helper()
	_, claims, _, _ := jwtParts(t, resp["id_token"].(string))
	raw, present := claims["groups"].([]any)
	for _, g := range raw {
		groups = append(groups, g.(string))
	}
	return groups, present
}

func userinfoGroups(t *testing.T, e *resourceEnv, resp map[string]any) (groups []string, present bool) {
	t.Helper()
	req := httptest.NewRequest("GET", "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+resp["access_token"].(string))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("userinfo: %d %s", rec.Code, rec.Body)
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	raw, present := m["groups"].([]any)
	for _, g := range raw {
		groups = append(groups, g.(string))
	}
	return groups, present
}

func TestGroupsClaimInIDTokenAndUserinfo(t *testing.T) {
	e := newGroupsEnv(t)

	r := e.gappExchange(t, e.gappCode(t, "bob", "openid groups billing:read"))
	want := []string{"admin", "user"}
	if got, ok := idTokenGroups(t, r); !ok || !slices.Equal(got, want) {
		t.Fatalf("id token groups = %v (present %v), want %v", got, ok, want)
	}
	if got, ok := userinfoGroups(t, e, r); !ok || !slices.Equal(got, want) {
		t.Fatalf("userinfo groups = %v (present %v), want %v", got, ok, want)
	}

	// The same name on another resource is released only for that resource:
	// bob is only a plain viewer on crm, which grants no groups.
	r = e.gappExchange(t, e.gappCode(t, "bob", "openid groups crm:read"))
	if got, ok := idTokenGroups(t, r); ok {
		t.Fatalf("crm viewer has no groups, got %v", got)
	}
}

func TestGroupsClaimIsOptIn(t *testing.T) {
	e := newGroupsEnv(t)

	for name, scope := range map[string]string{
		"no groups scope":   "openid billing:read",
		"no resource scope": "openid groups",
	} {
		r := e.gappExchange(t, e.gappCode(t, "bob", scope))
		if got, ok := idTokenGroups(t, r); ok {
			t.Errorf("%s: id token has groups %v", name, got)
		}
		if got, ok := userinfoGroups(t, e, r); ok {
			t.Errorf("%s: userinfo has groups %v", name, got)
		}
	}
}

func TestGroupsFollowRoleChangesOnRefresh(t *testing.T) {
	e := newGroupsEnv(t)
	ctx := context.Background()

	r := e.gappExchange(t, e.gappCode(t, "bob", "openid offline_access groups billing:read"))
	refresh := func(tok string) map[string]any {
		return e.token(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"gapp"}, "refresh_token": {tok}})
	}

	// Taking the "boss" role away leaves the "viewer" role, so the admin group
	// goes away at the next refresh while the grant survives.
	if err := e.svc.UnassignRole(ctx, e.bob, "billing", "boss"); err != nil {
		t.Fatal(err)
	}
	r2 := refresh(r["refresh_token"].(string))
	if r2["_status"] != 200 {
		t.Fatalf("refresh: %v", r2)
	}
	if got, _ := idTokenGroups(t, r2); !slices.Equal(got, []string{"user"}) {
		t.Fatalf("groups after refresh = %v, want [user]", got)
	}
}

func TestGroupsNeverInClientCredentialsTokens(t *testing.T) {
	e := newGroupsEnv(t)
	ctx := context.Background()
	_, secret, err := e.svc.CreateClient(ctx, service.CreateClientParams{
		ID: "machine", Confidential: true, Scopes: []string{"billing:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := e.token(t, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"machine"}, "client_secret": {secret},
	})
	if r["_status"] != 200 || r["id_token"] != nil {
		t.Fatalf("client_credentials: %v", r)
	}
}
