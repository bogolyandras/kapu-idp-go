package store

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func newAPI() Resource {
	return Resource{
		ID: "billing", Name: "Billing API", Audience: "https://billing.example.com",
		Scopes: []string{"invoices:read", "invoices:write"},
		Roles: []Role{
			{Name: "viewer", Scopes: []string{"invoices:read"}},
			{Name: "editor", Scopes: []string{"invoices:read", "invoices:write"}},
		},
	}
}

func TestResourceCreateAndLookup(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	r, err := s.CreateResource(ctx, newAPI())
	if err != nil {
		t.Fatal(err)
	}
	if r.Builtin || r.CreatedAt.IsZero() || !slices.Equal(r.Scopes, []string{"invoices:read", "invoices:write"}) {
		t.Fatalf("unexpected resource: %+v", r)
	}
	if len(r.Roles) != 2 || r.Roles[0].Name != "editor" || !slices.Equal(r.Roles[0].Scopes, []string{"invoices:read", "invoices:write"}) {
		t.Fatalf("unexpected roles: %+v", r.Roles)
	}
	byAud, err := s.ResourceByAudience(ctx, "https://billing.example.com")
	if err != nil || byAud.ID != "billing" {
		t.Fatalf("by audience: %+v %v", byAud, err)
	}
	if _, err := s.ResourceByID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	list, err := s.ListResources(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
}

func TestResourceConflictsAndRoleScopeValidation(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.CreateResource(ctx, newAPI()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateResource(ctx, newAPI()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate id: %v", err)
	}
	other := newAPI()
	other.ID = "billing2"
	if _, err := s.CreateResource(ctx, other); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate audience: %v", err)
	}

	bad := Resource{ID: "x", Name: "x", Audience: "x", Scopes: []string{"a"},
		Roles: []Role{{Name: "r", Scopes: []string{"undeclared"}}}}
	if _, err := s.CreateResource(ctx, bad); !errors.Is(err, ErrNotFound) {
		t.Fatalf("undeclared scope: %v", err)
	}
	if _, err := s.ResourceByID(ctx, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed create must roll back")
	}
}

func TestRoleAssignmentAndUserScopes(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.CreateResource(ctx, newAPI()); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, "alice", "alice@example.com", "hash", false)
	if err != nil {
		t.Fatal(err)
	}

	if scopes, err := s.UserScopes(ctx, u.ID, "billing"); err != nil || len(scopes) != 0 {
		t.Fatalf("no roles yet: %v %v", scopes, err)
	}
	for _, role := range []string{"viewer", "editor", "viewer"} { // repeat is idempotent
		if err := s.AssignRole(ctx, u.ID, "billing", role); err != nil {
			t.Fatal(err)
		}
	}
	roles, _ := s.UserRoles(ctx, u.ID, "billing")
	if !slices.Equal(roles, []string{"editor", "viewer"}) {
		t.Fatalf("roles = %v", roles)
	}
	scopes, err := s.UserScopes(ctx, u.ID, "billing")
	if err != nil || !slices.Equal(scopes, []string{"invoices:read", "invoices:write"}) {
		t.Fatalf("scopes = %v, %v", scopes, err)
	}

	if err := s.AssignRole(ctx, u.ID, "billing", "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown role: %v", err)
	}
	if err := s.AssignRole(ctx, "nobody", "billing", "viewer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}

	if err := s.UnassignRole(ctx, u.ID, "billing", "editor"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnassignRole(ctx, u.ID, "billing", "editor"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second unassign: %v", err)
	}
	scopes, _ = s.UserScopes(ctx, u.ID, "billing")
	if !slices.Equal(scopes, []string{"invoices:read"}) {
		t.Fatalf("scopes after unassign = %v", scopes)
	}
}

func TestDeleteResourceCascadesAndProtectsBuiltin(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.CreateResource(ctx, newAPI()); err != nil {
		t.Fatal(err)
	}
	u, _ := s.CreateUser(ctx, "bob", "bob@example.com", "hash", false)
	if err := s.AssignRole(ctx, u.ID, "billing", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteResource(ctx, "billing"); err != nil {
		t.Fatal(err)
	}
	var n int
	for _, table := range []string{"resource_scopes", "resource_roles", "role_scopes", "user_roles"} {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s not cleaned up (n=%d err=%v)", table, n, err)
		}
	}
	if err := s.DeleteResource(ctx, "billing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	admin := Resource{ID: "admin", Name: "Admin API", Audience: "admin", Builtin: true, Scopes: []string{"admin:config"}}
	if _, err := s.CreateResource(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteResource(ctx, "admin"); !errors.Is(err, ErrProtected) {
		t.Fatalf("builtin delete: %v", err)
	}
}

func TestScopeNamesAreUniqueAcrossResources(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.CreateResource(ctx, newAPI()); err != nil {
		t.Fatal(err)
	}
	clash := Resource{ID: "other", Name: "o", Audience: "https://other.example.com", Scopes: []string{"invoices:read"}}
	if _, err := s.CreateResource(ctx, clash); !errors.Is(err, ErrConflict) {
		t.Fatalf("clashing scope: %v", err)
	}
	owners, err := s.ScopeOwners(ctx)
	if err != nil || owners["invoices:write"] != (ScopeOwner{"billing", "https://billing.example.com"}) || len(owners) != 2 {
		t.Fatalf("owners = %v, %v", owners, err)
	}
}

func TestResourceGroups(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	billing := newAPI()
	billing.Groups = []string{"admin", "user"}
	billing.Roles = []Role{
		{Name: "viewer", Scopes: []string{"invoices:read"}, Groups: []string{"user"}},
		{Name: "boss", Scopes: []string{"invoices:read"}, Groups: []string{"admin", "user"}},
	}
	if _, err := s.CreateResource(ctx, billing); err != nil {
		t.Fatal(err)
	}
	// The same group name on another resource is fine (unlike scope names).
	crm := Resource{ID: "crm", Name: "crm", Audience: "https://crm.example.com", Scopes: []string{"crm:read"},
		Groups: []string{"admin"}, Roles: []Role{{Name: "boss", Scopes: []string{"crm:read"}, Groups: []string{"admin"}}}}
	if _, err := s.CreateResource(ctx, crm); err != nil {
		t.Fatal(err)
	}

	got, err := s.ResourceByID(ctx, "billing")
	if err != nil || !slices.Equal(got.Groups, []string{"admin", "user"}) {
		t.Fatalf("groups = %v, %v", got.Groups, err)
	}
	if got.Roles[0].Name != "boss" || !slices.Equal(got.Roles[0].Groups, []string{"admin", "user"}) ||
		!slices.Equal(got.Roles[1].Groups, []string{"user"}) {
		t.Fatalf("role groups = %+v", got.Roles)
	}

	// A role cannot grant a group its resource does not define, and the failed
	// create leaves nothing behind.
	bad := Resource{ID: "x", Name: "x", Audience: "x", Groups: []string{"a"},
		Roles: []Role{{Name: "r", Groups: []string{"undeclared"}}}}
	if _, err := s.CreateResource(ctx, bad); !errors.Is(err, ErrNotFound) {
		t.Fatalf("undeclared group: %v", err)
	}
	if _, err := s.ResourceByID(ctx, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed create must roll back")
	}

	u, err := s.CreateUser(ctx, "alice", "alice@example.com", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if g, err := s.UserGroups(ctx, u.ID, "billing"); err != nil || len(g) != 0 {
		t.Fatalf("no roles yet: %v %v", g, err)
	}
	for _, role := range []string{"viewer", "boss"} {
		if err := s.AssignRole(ctx, u.ID, "billing", role); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AssignRole(ctx, u.ID, "crm", "boss"); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.UserGroups(ctx, u.ID, "billing"); !slices.Equal(g, []string{"admin", "user"}) {
		t.Fatalf("billing groups = %v", g)
	}
	all, err := s.UserGroupAssignments(ctx, u.ID)
	want := []GroupAssignment{{"billing", "admin"}, {"billing", "user"}, {"crm", "admin"}}
	if err != nil || !slices.Equal(all, want) {
		t.Fatalf("assignments = %v, %v", all, err)
	}

	// Replacing drops the group "admin" from billing, and with it from roles.
	billing.Groups = []string{"user"}
	billing.Roles = []Role{{Name: "viewer", Scopes: []string{"invoices:read"}, Groups: []string{"user"}}}
	if _, err := s.ReplaceResource(ctx, billing); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.UserGroups(ctx, u.ID, "billing"); !slices.Equal(g, []string{"user"}) {
		t.Fatalf("after replace = %v", g)
	}
	if g, _ := s.UserGroups(ctx, u.ID, "crm"); !slices.Equal(g, []string{"admin"}) {
		t.Fatalf("crm must be untouched, got %v", g)
	}

	// Deleting the resource cascades.
	if err := s.DeleteResource(ctx, "billing"); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.UserGroups(ctx, u.ID, "billing"); len(g) != 0 {
		t.Fatalf("groups survived delete: %v", g)
	}
}
