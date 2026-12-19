package admin

import (
	"net/http"
	"time"

	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
)

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// orEmpty makes nil slices encode as [] rather than null.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- clients ----

type clientBody struct {
	Name         string   `json:"name"`
	Confidential bool     `json:"confidential"`
	Scopes       []string `json:"scopes"`
	GrantTypes   []string `json:"grant_types"`
	RedirectURIs []string `json:"redirect_uris"`

	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	// SigningAlg is ES256 or RS256; omitted or null uses the server default.
	SigningAlg string `json:"signing_alg"`
}

func clientJSON(c store.Client) map[string]any {
	var alg any // null: the server default
	if c.SigningAlg != "" {
		alg = c.SigningAlg
	}
	return map[string]any{
		"signing_alg": alg,
		"id":          c.ID, "name": c.Name, "confidential": !c.Public(),
		"scopes": orEmpty(c.Scopes), "grant_types": orEmpty(c.GrantTypes),
		"redirect_uris": orEmpty(c.RedirectURIs), "post_logout_redirect_uris": orEmpty(c.PostLogoutRedirectURIs),
		"created_at": ts(c.CreatedAt),
	}
}

func (a *api) listClients(w http.ResponseWriter, r *http.Request) {
	cs, err := a.svc.ListClients(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		out = append(out, clientJSON(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (a *api) getClient(w http.ResponseWriter, r *http.Request) {
	c, err := a.svc.GetClient(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, clientJSON(c))
}

// putClient creates (201, with the generated secret for a confidential client,
// shown once) or replaces (200) the client with the caller-chosen ID.
func (a *api) putClient(w http.ResponseWriter, r *http.Request) {
	var b clientBody
	if !decode(w, r, &b) {
		return
	}
	c, secret, created, err := a.svc.PutClient(r.Context(), service.CreateClientParams{
		ID: r.PathValue("id"), Name: b.Name, RedirectURIs: b.RedirectURIs, Scopes: b.Scopes,
		GrantTypes: b.GrantTypes, Confidential: b.Confidential, PostLogoutRedirectURIs: b.PostLogoutRedirectURIs,
		SigningAlg: b.SigningAlg,
	})
	if err != nil {
		fail(w, err)
		return
	}
	out, status := clientJSON(c), http.StatusOK
	if created {
		status = http.StatusCreated
		if secret != "" {
			out["client_secret"] = secret
		}
	}
	writeJSON(w, status, out)
}

func (a *api) deleteClient(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) rotateSecret(w http.ResponseWriter, r *http.Request) {
	secret, err := a.svc.RotateClientSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}

// ---- resources ----

type roleBody struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
	Groups []string `json:"groups"`
}

type resourceBody struct {
	Name     string     `json:"name"`
	Audience string     `json:"audience"`
	Scopes   []string   `json:"scopes"`
	Groups   []string   `json:"groups"`
	Roles    []roleBody `json:"roles"`
}

func resourceJSON(r store.Resource) map[string]any {
	roles := make([]roleBody, 0, len(r.Roles))
	for _, role := range r.Roles {
		roles = append(roles, roleBody{Name: role.Name, Scopes: orEmpty(role.Scopes), Groups: orEmpty(role.Groups)})
	}
	return map[string]any{
		"id": r.ID, "name": r.Name, "audience": r.Audience, "builtin": r.Builtin,
		"scopes": orEmpty(r.Scopes), "groups": orEmpty(r.Groups), "roles": roles, "created_at": ts(r.CreatedAt),
	}
}

func (a *api) listResources(w http.ResponseWriter, r *http.Request) {
	rs, err := a.svc.ListResources(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rs))
	for _, x := range rs {
		out = append(out, resourceJSON(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": out})
}

func (a *api) getResource(w http.ResponseWriter, r *http.Request) {
	x, err := a.svc.GetResource(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resourceJSON(x))
}

func (a *api) putResource(w http.ResponseWriter, r *http.Request) {
	var b resourceBody
	if !decode(w, r, &b) {
		return
	}
	p := service.CreateResourceParams{ID: r.PathValue("id"), Name: b.Name, Audience: b.Audience, Scopes: b.Scopes, Groups: b.Groups}
	for _, role := range b.Roles {
		p.Roles = append(p.Roles, service.RoleParams{Name: role.Name, Scopes: role.Scopes, Groups: role.Groups})
	}
	x, created, err := a.svc.PutResource(r.Context(), p)
	if err != nil {
		fail(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, resourceJSON(x))
}

func (a *api) deleteResource(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteResource(r.Context(), r.PathValue("id")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- users ----

// createUserBody has no is_admin field, and unknown fields are rejected:
// admins are only created with the CLI.
type createUserBody struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func userJSON(u store.User) map[string]any {
	return map[string]any{
		"id": u.ID, "username": u.Username, "email": u.Email, "is_admin": u.IsAdmin, "created_at": ts(u.CreatedAt),
	}
}

func (a *api) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := a.svc.ListUsers(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(us))
	for _, u := range us {
		out = append(out, userJSON(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (a *api) createUser(w http.ResponseWriter, r *http.Request) {
	var b createUserBody
	if !decode(w, r, &b) {
		return
	}
	u, err := a.svc.CreateUser(r.Context(), service.CreateUserParams{
		Username: b.Username, Email: b.Email, Password: b.Password, // IsAdmin is never set here
	})
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Location", Prefix+"/users/"+u.ID)
	writeJSON(w, http.StatusCreated, userJSON(u))
}

func (a *api) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := a.svc.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) deleteUser(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteUser(r.Context(), r.PathValue("id")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) resetPassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &b) {
		return
	}
	if err := a.svc.ResetPassword(r.Context(), r.PathValue("id"), b.Password); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) listRoles(w http.ResponseWriter, r *http.Request) {
	as, err := a.svc.UserAssignments(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]map[string]string, 0, len(as))
	for _, x := range as {
		out = append(out, map[string]string{"resource": x.ResourceID, "role": x.Role})
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": out})
}

func (a *api) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := a.svc.UserGroups(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]map[string]string, 0, len(gs))
	for _, x := range gs {
		out = append(out, map[string]string{"resource": x.ResourceID, "group": x.Group})
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (a *api) assignRole(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.AssignRole(r.Context(), r.PathValue("id"), r.PathValue("resource"), r.PathValue("role")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) unassignRole(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.UnassignRole(r.Context(), r.PathValue("id"), r.PathValue("resource"), r.PathValue("role")); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
