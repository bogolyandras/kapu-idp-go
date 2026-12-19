package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"kapu-idp-go/internal/store"
)

// jwtParts splits a compact JWT into its decoded header and claims, without
// trusting it: signature checks are done separately with the standard library.
func jwtParts(t *testing.T, tok string) (header, claims map[string]any, signingInput string, sig []byte) {
	t.Helper()
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		t.Fatalf("not a compact JWT: %q", tok)
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := json.Unmarshal(dec(p[0]), &header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(dec(p[1]), &claims); err != nil {
		t.Fatal(err)
	}
	return header, claims, p[0] + "." + p[1], dec(p[2])
}

// get performs a GET (or other method) against the handler.
func (e *tokenEnv) do(method, path string, mod func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// publicKeys fetches /jwks and returns the keys by kid.
func (e *tokenEnv) publicKeys(t *testing.T) map[string]*ecdsa.PublicKey {
	t.Helper()
	rec := e.do("GET", "/jwks", nil)
	if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("jwks: %d %v", rec.Code, rec.Header())
	}
	var doc struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Keys) == 0 {
		t.Fatalf("jwks body: %q %v", rec.Body.String(), err)
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range doc.Keys {
		if k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" || k["kid"] == "" {
			t.Fatalf("bad jwk: %v", k)
		}
		if _, private := k["d"]; private {
			t.Fatal("jwks leaks a private key")
		}
		x, _ := base64.RawURLEncoding.DecodeString(k["x"])
		y, _ := base64.RawURLEncoding.DecodeString(k["y"])
		if len(x) != 32 || len(y) != 32 {
			t.Fatalf("coordinates are not 32 bytes: %v", k)
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			t.Fatalf("jwk is not on the curve: %v", k)
		}
		out[k["kid"]] = pub
	}
	return out
}

// verified checks an ES256 JWT against the published keys and returns its
// header and claims.
func (e *tokenEnv) verified(t *testing.T, tok string) (map[string]any, map[string]any) {
	t.Helper()
	h, c, input, sig := jwtParts(t, tok)
	if h["alg"] != "ES256" {
		t.Fatalf("alg = %v", h["alg"])
	}
	pub := e.publicKeys(t)[h["kid"].(string)]
	if pub == nil {
		t.Fatalf("kid %v is not in the JWKS", h["kid"])
	}
	sum := sha256.Sum256([]byte(input))
	if len(sig) != 64 || !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatalf("bad signature on %q", tok)
	}
	return h, c
}

func TestDiscovery(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.do("GET", "/.well-known/openid-configuration", nil)
	if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age") {
		t.Fatalf("discovery: %d %v", rec.Code, rec.Header())
	}
	var d map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	const iss = "http://localhost:8080"
	for k, want := range map[string]string{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
		"userinfo_endpoint": iss + "/userinfo", "jwks_uri": iss + "/jwks",
	} {
		if d[k] != want {
			t.Errorf("%s = %v, want %s", k, d[k], want)
		}
	}
	for k, want := range map[string]string{
		"response_types_supported": "code", "code_challenge_methods_supported": "S256",
		"subject_types_supported": "public",
	} {
		if l, _ := d[k].([]any); len(l) != 1 || l[0] != want {
			t.Errorf("%s = %v, want [%s]", k, d[k], want)
		}
	}
}

func TestTokensAreSignedJWTs(t *testing.T) {
	e := newTokenEnv(t)

	code, err := e.st.CreateAuthCode(context.Background(), store.AuthCode{
		ClientID: "app", UserID: e.userID, RedirectURI: testRedirect, Scope: "openid profile offline_access",
		CodeChallenge: testChallenge(), Nonce: "n-0S6_WzA2Mj", AuthTime: time.Unix(1700000000, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	r := e.post(t, codeForm("app", code), nil)
	if r.Code != 200 {
		t.Fatalf("exchange: %d %v", r.Code, r.body)
	}

	// Access token (RFC 9068).
	h, c := e.verified(t, r.str("access_token"))
	if h["typ"] != "at+jwt" {
		t.Errorf("access token typ = %v", h["typ"])
	}
	if c["iss"] != "http://localhost:8080" || c["aud"] != "http://localhost:8080" || c["sub"] != e.userID ||
		c["client_id"] != "app" || c["scope"] != "openid profile offline_access" || c["jti"] == "" {
		t.Errorf("access token claims: %v", c)
	}
	if ttl := c["exp"].(float64) - c["iat"].(float64); ttl != 600 {
		t.Errorf("access token lifetime = %vs", ttl)
	}

	// ID token (OIDC Core section 2).
	h, c = e.verified(t, r.str("id_token"))
	if h["typ"] != "JWT" {
		t.Errorf("id token typ = %v", h["typ"])
	}
	if c["iss"] != "http://localhost:8080" || c["aud"] != "app" || c["sub"] != e.userID ||
		c["nonce"] != "n-0S6_WzA2Mj" || c["auth_time"] != float64(1700000000) {
		t.Errorf("id token claims: %v", c)
	}
	if _, ok := c["scope"]; ok {
		t.Error("id token carries a scope claim")
	}

	// A refresh returns fresh tokens; the ID token keeps auth_time and has no nonce.
	rr := e.post(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {r.str("refresh_token")}}, nil)
	if rr.Code != 200 {
		t.Fatalf("refresh: %d %v", rr.Code, rr.body)
	}
	_, c = e.verified(t, rr.str("id_token"))
	if c["auth_time"] != float64(1700000000) || c["nonce"] != nil || c["aud"] != "app" {
		t.Errorf("refreshed id token claims: %v", c)
	}
	_, c = e.verified(t, rr.str("access_token"))
	if c["sub"] != e.userID || c["scope"] != "openid profile offline_access" {
		t.Errorf("refreshed access token claims: %v", c)
	}

	// Machine token: client_id, no sub, no ID token.
	m := e.post(t, url.Values{"grant_type": {"client_credentials"}}, basic("terraform", e.tfSec))
	_, c = e.verified(t, m.str("access_token"))
	if c["client_id"] != "terraform" || c["scope"] != "admin:config" || c["sub"] != nil || m.str("id_token") != "" {
		t.Errorf("machine token: %v / id_token %q", c, m.str("id_token"))
	}
}

func TestUserinfo(t *testing.T) {
	e := newTokenEnv(t)
	exchange := func(client, scope string) tokenReply {
		r := e.post(t, codeForm(client, e.code(t, client, testRedirect, scope)), nil)
		if r.Code != 200 {
			t.Fatalf("exchange: %d %v", r.Code, r.body)
		}
		return r
	}
	bearer := func(tok string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
	}
	claims := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var m map[string]any
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &m) != nil {
			t.Fatalf("userinfo: %d %q", rec.Code, rec.Body.String())
		}
		return m
	}

	r := exchange("app", "openid profile")
	for _, method := range []string{"GET", "POST"} {
		rec := e.do(method, "/userinfo", bearer(r.str("access_token")))
		m := claims(rec)
		if m["sub"] != e.userID || m["preferred_username"] != "alice" || m["email"] != nil {
			t.Errorf("%s claims = %v", method, m)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: userinfo is cacheable", method)
		}
	}

	// Only the scopes the token has decide which claims are released.
	m := claims(e.do("GET", "/userinfo", bearer(exchange("app", "openid").str("access_token"))))
	if m["sub"] != e.userID || m["preferred_username"] != nil || m["email"] != nil {
		t.Errorf("openid-only claims = %v", m)
	}

	// Failures: always 401 with a Bearer challenge, never a body that explains why.
	machine := e.post(t, url.Values{"grant_type": {"client_credentials"}}, basic("terraform", e.tfSec)).str("access_token")
	tok := r.str("access_token")
	for name, mod := range map[string]func(*http.Request){
		"no header":    nil,
		"basic auth":   func(r *http.Request) { r.Header.Set("Authorization", "Basic YTpi") },
		"garbage":      bearer("abc"),
		"id token":     bearer(r.str("id_token")),
		"machine":      bearer(machine),
		"bad sig":      bearer(tok[:len(tok)-3] + "AAA"),
		"token in url": nil, // tokens in the query string are never accepted
	} {
		path := "/userinfo"
		if name == "token in url" {
			path += "?access_token=" + url.QueryEscape(tok)
		}
		rec := e.do("GET", path, mod)
		if rec.Code != 401 || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") || rec.Body.Len() != 0 {
			t.Errorf("%s: %d %v %q", name, rec.Code, rec.Header(), rec.Body.String())
		}
	}

	// A deleted user's tokens stop working at once.
	if _, err := e.raw.Exec(`DELETE FROM users WHERE id = ?`, e.userID); err != nil {
		t.Fatal(err)
	}
	if rec := e.do("GET", "/userinfo", bearer(tok)); rec.Code != 401 {
		t.Errorf("deleted user: %d", rec.Code)
	}
}

func TestUserinfoCORS(t *testing.T) {
	e := newTokenEnv(t)
	r := e.post(t, codeForm("app", e.code(t, "app", testRedirect, "openid")), nil)
	get := func(origin string) *httptest.ResponseRecorder {
		return e.do("GET", "/userinfo", func(req *http.Request) {
			req.Header.Set("Authorization", "Bearer "+r.str("access_token"))
			req.Header.Set("Origin", origin)
		})
	}
	if got := get("https://app.example").Header().Get("Access-Control-Allow-Origin"); got != "https://app.example" {
		t.Errorf("own origin: ACAO = %q", got)
	}
	if got := get("https://evil.example").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("foreign origin: ACAO = %q", got)
	}
	pre := e.do("OPTIONS", "/userinfo", func(req *http.Request) { req.Header.Set("Origin", "https://app.example") })
	if pre.Code != 204 || pre.Header().Get("Access-Control-Allow-Methods") != "GET, POST" {
		t.Errorf("preflight: %d %v", pre.Code, pre.Header())
	}
	if rec := e.do("OPTIONS", "/userinfo", func(req *http.Request) { req.Header.Set("Origin", "https://evil.example") }); rec.Code != 403 {
		t.Errorf("foreign preflight: %d", rec.Code)
	}
}

func TestDiscoveryListsBothSigningAlgorithms(t *testing.T) {
	e := newTokenEnv(t)
	var d map[string]any
	if err := json.Unmarshal(e.do("GET", "/.well-known/openid-configuration", nil).Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if l, _ := d["id_token_signing_alg_values_supported"].([]any); len(l) != 2 || l[0] != "ES256" || l[1] != "RS256" {
		t.Errorf("id_token_signing_alg_values_supported = %v", d["id_token_signing_alg_values_supported"])
	}
}
