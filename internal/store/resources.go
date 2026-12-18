package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// ErrProtected is returned when deleting a built-in resource.
var ErrProtected = errors.New("store: built-in resource")

// Role is a named set of scopes and groups on a resource.
type Role struct {
	Name   string
	Scopes []string
	Groups []string
}

// Resource is an API that tokens are issued for. Audience becomes the `aud` claim.
type Resource struct {
	ID        string
	Name      string
	Audience  string
	Builtin   bool
	Scopes    []string
	Groups    []string // labels released as the `groups` claim; unique per resource
	Roles     []Role
	CreatedAt time.Time
}

// SetResourceAudience changes a resource's audience. Returns ErrNotFound for an
// unknown resource and ErrConflict if another resource uses the audience.
func (s *Store) SetResourceAudience(ctx context.Context, id, audience string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE resources SET audience = ? WHERE id = ?`, audience, id)
	if err != nil {
		if isConflict(err) {
			return ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateResource inserts a resource with its scopes, groups and roles atomically.
// Every scope a role lists must be one of r.Scopes and every group one of
// r.Groups (else ErrNotFound).
// Returns ErrConflict if the ID or audience is taken, or a scope name is
// already defined by another resource (scope names are unique across resources).
func (s *Store) CreateResource(ctx context.Context, r Resource) (Resource, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO resources (id, name, audience, builtin, created_at) VALUES (?, ?, ?, ?, ?)`,
		r.ID, r.Name, r.Audience, r.Builtin, time.Now().UTC().Unix()); err != nil {
		if isConflict(err) {
			return Resource{}, ErrConflict
		}
		return Resource{}, err
	}
	var declared []string
	for _, sc := range r.Scopes {
		if slices.Contains(declared, sc) {
			continue
		}
		declared = append(declared, sc)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO resource_scopes (resource_id, name) VALUES (?, ?)`, r.ID, sc); err != nil {
			if isConflict(err) { // the scope name belongs to another resource
				return Resource{}, ErrConflict
			}
			return Resource{}, err
		}
	}
	for _, g := range r.Groups {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO resource_groups (resource_id, name) VALUES (?, ?)`, r.ID, g); err != nil {
			return Resource{}, err
		}
	}
	if err := insertRoles(ctx, tx, r); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(); err != nil {
		return Resource{}, err
	}
	return s.ResourceByID(ctx, r.ID)
}

// insertRoles writes r's roles with their scopes and groups. Scopes and groups
// must already be declared in r (else ErrNotFound); existing rows are kept.
func insertRoles(ctx context.Context, tx *sql.Tx, r Resource) error {
	for _, role := range r.Roles {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO resource_roles (resource_id, name) VALUES (?, ?)`, r.ID, role.Name); err != nil {
			return err
		}
		for _, sc := range role.Scopes {
			if !slices.Contains(r.Scopes, sc) {
				return ErrNotFound
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO role_scopes (resource_id, role, scope) VALUES (?, ?, ?)`, r.ID, role.Name, sc); err != nil {
				return err
			}
		}
		for _, g := range role.Groups {
			if !slices.Contains(r.Groups, g) {
				return ErrNotFound
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO role_groups (resource_id, role, grp) VALUES (?, ?, ?)`, r.ID, role.Name, g); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResourceByID returns the resource with its scopes and roles, or ErrNotFound.
func (s *Store) ResourceByID(ctx context.Context, id string) (Resource, error) {
	return s.loadResource(ctx, `id = ?`, id)
}

// ResourceByAudience returns the resource whose `aud` is audience, or ErrNotFound.
func (s *Store) ResourceByAudience(ctx context.Context, audience string) (Resource, error) {
	return s.loadResource(ctx, `audience = ?`, audience)
}

func (s *Store) loadResource(ctx context.Context, where string, arg string) (Resource, error) {
	var r Resource
	var created int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, audience, builtin, created_at FROM resources WHERE `+where, arg).
		Scan(&r.ID, &r.Name, &r.Audience, &r.Builtin, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Resource{}, ErrNotFound
	}
	if err != nil {
		return Resource{}, err
	}
	r.CreatedAt = time.Unix(created, 0).UTC()

	if r.Scopes, err = s.queryStrings(ctx,
		`SELECT name FROM resource_scopes WHERE resource_id = ? ORDER BY name`, r.ID); err != nil {
		return Resource{}, err
	}
	if r.Groups, err = s.queryStrings(ctx,
		`SELECT name FROM resource_groups WHERE resource_id = ? ORDER BY name`, r.ID); err != nil {
		return Resource{}, err
	}
	names, err := s.queryStrings(ctx,
		`SELECT name FROM resource_roles WHERE resource_id = ? ORDER BY name`, r.ID)
	if err != nil {
		return Resource{}, err
	}
	for _, n := range names {
		scopes, err := s.queryStrings(ctx,
			`SELECT scope FROM role_scopes WHERE resource_id = ? AND role = ? ORDER BY scope`, r.ID, n)
		if err != nil {
			return Resource{}, err
		}
		groups, err := s.queryStrings(ctx,
			`SELECT grp FROM role_groups WHERE resource_id = ? AND role = ? ORDER BY grp`, r.ID, n)
		if err != nil {
			return Resource{}, err
		}
		r.Roles = append(r.Roles, Role{Name: n, Scopes: scopes, Groups: groups})
	}
	return r, nil
}

// ListResources returns all resources ordered by ID.
func (s *Store) ListResources(ctx context.Context) ([]Resource, error) {
	ids, err := s.queryStrings(ctx, `SELECT id FROM resources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out := make([]Resource, 0, len(ids))
	for _, id := range ids {
		r, err := s.ResourceByID(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// DeleteResource removes a resource; its scopes, roles and assignments cascade.
// Returns ErrNotFound if it does not exist and ErrProtected if it is built in.
func (s *Store) DeleteResource(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM resources WHERE id = ? AND builtin = 0`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var builtin bool
		err := s.db.QueryRowContext(ctx, `SELECT builtin FROM resources WHERE id = ?`, id).Scan(&builtin)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return ErrProtected
	}
	return nil
}

// AssignRole gives a user a role on a resource. It is idempotent. Returns
// ErrNotFound if the user, resource or role does not exist.
func (s *Store) AssignRole(ctx context.Context, userID, resourceID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO user_roles (user_id, resource_id, role) VALUES (?, ?, ?)`, userID, resourceID, role)
	if isForeignKey(err) {
		return ErrNotFound
	}
	return err
}

// UnassignRole removes a role from a user. Returns ErrNotFound if the user did not hold it.
func (s *Store) UnassignRole(ctx context.Context, userID, resourceID, role string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM user_roles WHERE user_id = ? AND resource_id = ? AND role = ?`, userID, resourceID, role)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UserRoles returns the roles a user holds on a resource, sorted.
func (s *Store) UserRoles(ctx context.Context, userID, resourceID string) ([]string, error) {
	return s.queryStrings(ctx,
		`SELECT role FROM user_roles WHERE user_id = ? AND resource_id = ? ORDER BY role`, userID, resourceID)
}

// UserScopes returns the union of scopes the user's roles grant on a resource, sorted.
func (s *Store) UserScopes(ctx context.Context, userID, resourceID string) ([]string, error) {
	return s.queryStrings(ctx,
		`SELECT DISTINCT rs.scope FROM user_roles ur
		   JOIN role_scopes rs ON rs.resource_id = ur.resource_id AND rs.role = ur.role
		  WHERE ur.user_id = ? AND ur.resource_id = ?
		  ORDER BY rs.scope`, userID, resourceID)
}

// UserGroups returns the union of groups the user's roles grant on a resource, sorted.
func (s *Store) UserGroups(ctx context.Context, userID, resourceID string) ([]string, error) {
	return s.queryStrings(ctx,
		`SELECT DISTINCT rg.grp FROM user_roles ur
		   JOIN role_groups rg ON rg.resource_id = ur.resource_id AND rg.role = ur.role
		  WHERE ur.user_id = ? AND ur.resource_id = ?
		  ORDER BY rg.grp`, userID, resourceID)
}

// queryStrings runs a single-column query and returns the values. It closes
// the rows before returning, which the single-connection pool requires.
func (s *Store) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ScopeOwner is the resource that defines a scope.
type ScopeOwner struct {
	ResourceID string
	Audience   string
}

// ScopeOwners maps every resource-defined scope name to its resource.
func (s *Store) ScopeOwners(ctx context.Context) (map[string]ScopeOwner, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT rs.name, r.id, r.audience FROM resource_scopes rs JOIN resources r ON r.id = rs.resource_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ScopeOwner{}
	for rows.Next() {
		var name string
		var o ScopeOwner
		if err := rows.Scan(&name, &o.ResourceID, &o.Audience); err != nil {
			return nil, err
		}
		out[name] = o
	}
	return out, rows.Err()
}

// Assignment is a role a user holds on a resource.
type Assignment struct {
	ResourceID string
	Role       string
}

// UserAssignments returns every role the user holds, ordered by resource and role.
func (s *Store) UserAssignments(ctx context.Context, userID string) ([]Assignment, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT resource_id, role FROM user_roles WHERE user_id = ? ORDER BY resource_id, role`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Assignment
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.ResourceID, &a.Role); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GroupAssignment is a group a user holds on a resource through a role.
type GroupAssignment struct {
	ResourceID string
	Group      string
}

// UserGroupAssignments returns every group the user holds through their roles,
// ordered by resource and group.
func (s *Store) UserGroupAssignments(ctx context.Context, userID string) ([]GroupAssignment, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT rg.resource_id, rg.grp FROM user_roles ur
		   JOIN role_groups rg ON rg.resource_id = ur.resource_id AND rg.role = ur.role
		  WHERE ur.user_id = ?
		  ORDER BY rg.resource_id, rg.grp`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GroupAssignment
	for rows.Next() {
		var g GroupAssignment
		if err := rows.Scan(&g.ResourceID, &g.Group); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ReplaceResource makes an existing resource equal to r (name, audience,
// scopes, groups, roles and their scopes and groups) in one transaction. Roles that remain keep
// their user assignments; roles that disappear lose theirs. Returns
// ErrNotFound if it does not exist, ErrProtected if it is built in and
// ErrConflict if the audience or a new scope name is taken.
func (s *Store) ReplaceResource(ctx context.Context, r Resource) (Resource, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback()

	var builtin bool
	err = tx.QueryRowContext(ctx, `SELECT builtin FROM resources WHERE id = ?`, r.ID).Scan(&builtin)
	if errors.Is(err, sql.ErrNoRows) {
		return Resource{}, ErrNotFound
	}
	if err != nil {
		return Resource{}, err
	}
	if builtin {
		return Resource{}, ErrProtected
	}
	if _, err := tx.ExecContext(ctx, `UPDATE resources SET name = ?, audience = ? WHERE id = ?`, r.Name, r.Audience, r.ID); err != nil {
		if isConflict(err) {
			return Resource{}, ErrConflict
		}
		return Resource{}, err
	}
	oldScopes, err := txStrings(ctx, tx, `SELECT name FROM resource_scopes WHERE resource_id = ?`, r.ID)
	if err != nil {
		return Resource{}, err
	}
	oldRoles, err := txStrings(ctx, tx, `SELECT name FROM resource_roles WHERE resource_id = ?`, r.ID)
	if err != nil {
		return Resource{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_scopes WHERE resource_id = ?`, r.ID); err != nil {
		return Resource{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_groups WHERE resource_id = ?`, r.ID); err != nil {
		return Resource{}, err
	}
	oldGroups, err := txStrings(ctx, tx, `SELECT name FROM resource_groups WHERE resource_id = ?`, r.ID)
	if err != nil {
		return Resource{}, err
	}
	for _, g := range oldGroups {
		if !slices.Contains(r.Groups, g) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM resource_groups WHERE resource_id = ? AND name = ?`, r.ID, g); err != nil {
				return Resource{}, err
			}
		}
	}
	for _, sc := range oldScopes {
		if !slices.Contains(r.Scopes, sc) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM resource_scopes WHERE resource_id = ? AND name = ?`, r.ID, sc); err != nil {
				return Resource{}, err
			}
		}
	}
	for _, name := range oldRoles {
		if !slices.ContainsFunc(r.Roles, func(x Role) bool { return x.Name == name }) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM resource_roles WHERE resource_id = ? AND name = ?`, r.ID, name); err != nil {
				return Resource{}, err
			}
		}
	}
	for _, sc := range r.Scopes {
		if slices.Contains(oldScopes, sc) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO resource_scopes (resource_id, name) VALUES (?, ?)`, r.ID, sc); err != nil {
			if isConflict(err) {
				return Resource{}, ErrConflict
			}
			return Resource{}, err
		}
	}
	for _, g := range r.Groups {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO resource_groups (resource_id, name) VALUES (?, ?)`, r.ID, g); err != nil {
			return Resource{}, err
		}
	}
	if err := insertRoles(ctx, tx, r); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(); err != nil {
		return Resource{}, err
	}
	return s.ResourceByID(ctx, r.ID)
}

// txStrings is queryStrings inside a transaction.
func txStrings(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
