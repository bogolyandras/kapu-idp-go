package service

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"kapu-idp-go/internal/store"
)

// algEnv has a resource and two machine clients: "es" (server default) and
// "rs" (RS256).
func algEnv(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	ctx := context.Background()
	s, st := newSvc(t)
	if _, err := s.CreateResource(ctx, CreateResourceParams{ID: "billing", Audience: "https://billing.example.com", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	for id, alg := range map[string]string{"es": "", "rs": AlgRS256} {
		if _, _, err := s.CreateClient(ctx, CreateClientParams{
			ID: id, Scopes: []string{"read"}, GrantTypes: []string{GrantClientCredentials}, Confidential: true, SigningAlg: alg,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return s, st
}

func tokenAlg(t *testing.T, tok string) string {
	t.Helper()
	h, _ := parseUnverified(t, tok)
	alg, _ := h["alg"].(string)
	return alg
}

func TestClientsGetTheirOwnAlgorithm(t *testing.T) {
	ctx := context.Background()
	s, _ := algEnv(t)
	for id, want := range map[string]string{"es": AlgES256, "rs": AlgRS256} {
		c, err := s.GetClient(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := s.ClientCredentials(ctx, c, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := tokenAlg(t, resp.AccessToken); got != want {
			t.Errorf("%s access token alg = %s, want %s", id, got, want)
		}
		// Both verify, whichever algorithm signed them.
		if _, err := s.VerifyAccessTokenFor(ctx, resp.AccessToken, "https://billing.example.com"); err != nil {
			t.Errorf("%s token rejected: %v", id, err)
		}
		idt, err := s.mintIDToken(ctx, "u1", id, time.Now(), "", "openid")
		if err != nil {
			t.Fatal(err)
		}
		if got := tokenAlg(t, idt); got != want {
			t.Errorf("%s ID token alg = %s, want %s", id, got, want)
		}
		if _, err := s.VerifyIDTokenHint(ctx, idt); err != nil {
			t.Errorf("%s ID token hint rejected: %v", id, err)
		}
	}
}

func TestJWKSHoldsBothKeyTypes(t *testing.T) {
	ctx := context.Background()
	s, _ := algEnv(t)
	c, _ := s.GetClient(ctx, "rs")
	resp, err := s.ClientCredentials(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.mintAccessToken(ctx, "", "es", "read"); err != nil {
		t.Fatal(err)
	}
	jwks, err := s.JWKS(ctx)
	if err != nil || len(jwks) != 2 {
		t.Fatalf("jwks = %+v, %v", jwks, err)
	}
	var rsa_ *JWK
	for i, k := range jwks {
		switch k.Alg {
		case AlgES256:
			if k.Kty != "EC" || k.Crv != "P-256" || k.X == "" || k.Y == "" || k.N != "" || k.E != "" {
				t.Errorf("bad EC jwk: %+v", k)
			}
		case AlgRS256:
			rsa_ = &jwks[i]
			if k.Kty != "RSA" || k.N == "" || k.E != "AQAB" || k.X != "" || k.Crv != "" || k.Use != "sig" {
				t.Errorf("bad RSA jwk: %+v", k)
			}
		}
	}
	if rsa_ == nil {
		t.Fatal("no RSA key published")
	}

	// Verify the RS256 token from the published n and e with the standard
	// library only, to catch encoding mistakes in the JWK.
	nb, err1 := base64.RawURLEncoding.DecodeString(rsa_.N)
	eb, err2 := base64.RawURLEncoding.DecodeString(rsa_.E)
	if err1 != nil || err2 != nil || len(nb) == 0 || nb[0] == 0 {
		t.Fatalf("n/e encoding: %v %v", err1, err2)
	}
	if len(nb)*8 != rsaKeyBits {
		t.Errorf("modulus has %d bits", len(nb)*8)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	parts := strings.Split(resp.AccessToken, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("RS256 signature does not verify with the published key: %v", err)
	}
}

func TestRotateOneAlgorithmOnly(t *testing.T) {
	ctx := context.Background()
	s, st := algEnv(t)
	tokens := map[string]string{}
	for id := range map[string]bool{"es": true, "rs": true} {
		c, _ := s.GetClient(ctx, id)
		resp, err := s.ClientCredentials(ctx, c, "")
		if err != nil {
			t.Fatal(err)
		}
		tokens[id] = resp.AccessToken
	}
	esKID, _ := parseUnverified(t, tokens["es"])
	kid, err := s.RotateSigningKey(ctx, AlgRS256)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := st.ListSigningKeys(ctx)
	active := map[string]string{}
	for _, k := range keys {
		if k.Active {
			active[k.Alg] = k.KID
		}
	}
	if len(keys) != 3 || active[AlgRS256] != kid || active[AlgES256] != esKID["kid"] {
		t.Fatalf("keys after rotating RS256: %d keys", len(keys))
	}
	for id, tok := range tokens { // tokens from before the rotation still verify
		if _, err := s.VerifyAccessTokenFor(ctx, tok, "https://billing.example.com"); err != nil {
			t.Errorf("%s token after rotation: %v", id, err)
		}
	}
	if _, err := s.RotateSigningKey(ctx, "PS256"); !isValidation(err) {
		t.Errorf("unsupported algorithm: %v", err)
	}
}

func TestOneActiveKeyPerAlgorithm(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "kapu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var wg sync.WaitGroup
	for range 3 { // separate services, like server and CLI starting together
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := New(st, "http://localhost:8080").activeKey(ctx, AlgRS256); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	keys, err := st.ListSigningKeys(ctx)
	if err != nil || len(keys) != 1 || keys[0].Alg != AlgRS256 || !keys[0].Active {
		t.Fatalf("keys = %d keys, %v", len(keys), err)
	}
	// The ES256 key is created independently, next to the RSA one.
	if _, err := New(st, "http://localhost:8080").activeKey(ctx, AlgES256); err != nil {
		t.Fatal(err)
	}
	if keys, _ = st.ListSigningKeys(ctx); len(keys) != 2 {
		t.Fatalf("keys = %d keys", len(keys))
	}
	// The unique index refuses a second active key of one algorithm.
	k, _ := newSigningKey(AlgES256)
	if ok, err := st.InsertSigningKeyIfNoActive(ctx, k); ok || err != nil {
		t.Fatalf("second active ES256 key stored: %v, %v", ok, err)
	}
}

func TestAlgorithmConfusionRejected(t *testing.T) {
	ctx := context.Background()
	s, st := algEnv(t)
	for _, id := range []string{"es", "rs"} {
		if _, err := s.mintAccessToken(ctx, "", id, "read"); err != nil {
			t.Fatal(err)
		}
	}
	keys, _ := st.ListSigningKeys(ctx)
	kids := map[string]string{}
	for _, k := range keys {
		kids[k.Alg] = k.KID
	}

	// The key function itself refuses a header that names the wrong algorithm.
	kf := s.keyFunc(ctx)
	for alg, method := range map[string]jwt.SigningMethod{AlgRS256: jwt.SigningMethodES256, AlgES256: jwt.SigningMethodRS256} {
		if _, err := kf(&jwt.Token{Method: method, Header: map[string]any{"kid": kids[alg]}}); err == nil {
			t.Errorf("%s key accepted for %s", alg, method.Alg())
		}
	}

	// Forged tokens: right kid, wrong algorithm, none, HS256 keyed with public bytes.
	claims := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": s.issuer, "aud": "https://billing.example.com", "client_id": "rs", "scope": "read",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}
	}
	forge := func(m jwt.SigningMethod, kid string, key any) string {
		tok := jwt.NewWithClaims(m, claims())
		tok.Header["kid"], tok.Header["typ"] = kid, accessTokenType
		out, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	forged := map[string]string{
		"RS256 header, EC kid": forge(jwt.SigningMethodRS256, kids[AlgES256], rk),
		"HS256, RSA kid":       forge(jwt.SigningMethodHS256, kids[AlgRS256], der),
		"none, RSA kid":        forge(jwt.SigningMethodNone, kids[AlgRS256], jwt.UnsafeAllowNoneSignatureType),
	}
	for name, tok := range forged {
		if _, err := s.VerifyAccessTokenFor(ctx, tok, "https://billing.example.com"); err != ErrInvalidToken {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestChangingClientAlgorithm(t *testing.T) {
	ctx := context.Background()
	s, _ := algEnv(t)
	c, _ := s.GetClient(ctx, "es")
	old, err := s.ClientCredentials(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.PutClient(ctx, CreateClientParams{
		ID: "es", Scopes: []string{"read"}, GrantTypes: []string{GrantClientCredentials}, Confidential: true, SigningAlg: AlgRS256,
	}); err != nil {
		t.Fatal(err)
	}
	c, _ = s.GetClient(ctx, "es")
	fresh, err := s.ClientCredentials(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	if tokenAlg(t, old.AccessToken) != AlgES256 || tokenAlg(t, fresh.AccessToken) != AlgRS256 {
		t.Errorf("algs: old %s, new %s", tokenAlg(t, old.AccessToken), tokenAlg(t, fresh.AccessToken))
	}
	for _, tok := range []string{old.AccessToken, fresh.AccessToken} {
		if _, err := s.VerifyAccessTokenFor(ctx, tok, "https://billing.example.com"); err != nil {
			t.Errorf("token rejected after the change: %v", err)
		}
	}
	// Back to the default: an empty value clears it.
	if _, _, _, err := s.PutClient(ctx, CreateClientParams{
		ID: "es", Scopes: []string{"read"}, GrantTypes: []string{GrantClientCredentials}, Confidential: true,
	}); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.GetClient(ctx, "es"); c.SigningAlg != "" {
		t.Errorf("signing alg = %q, want empty", c.SigningAlg)
	}
}

func TestSigningAlgValidationAndDefault(t *testing.T) {
	ctx := context.Background()
	s, _ := algEnv(t)
	if _, _, err := s.CreateClient(ctx, CreateClientParams{
		ID: "bad", Scopes: []string{"read"}, GrantTypes: []string{GrantClientCredentials}, Confidential: true, SigningAlg: "PS256",
	}); !isValidation(err) {
		t.Errorf("PS256: %v", err)
	}
	if err := s.SetDefaultSigningAlg("HS256"); err == nil {
		t.Error("unsupported default accepted")
	}
	// A server default of RS256 applies to clients without a choice.
	if err := s.SetDefaultSigningAlg(AlgRS256); err != nil {
		t.Fatal(err)
	}
	c, _ := s.GetClient(ctx, "es")
	resp, err := s.ClientCredentials(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenAlg(t, resp.AccessToken); got != AlgRS256 {
		t.Errorf("alg = %s, want the RS256 default", got)
	}
}

func TestEnsureKeysCreatesWhatClientsUse(t *testing.T) {
	ctx := context.Background()
	s, st := algEnv(t)
	if err := s.EnsureKeys(ctx); err != nil {
		t.Fatal(err)
	}
	algs, err := s.ActiveSigningAlgs(ctx)
	if err != nil || len(algs) != 2 || algs[0] != AlgES256 || algs[1] != AlgRS256 {
		t.Fatalf("algs = %v, %v", algs, err)
	}
	if keys, _ := st.ListSigningKeys(ctx); len(keys) != 2 {
		t.Fatalf("keys = %d keys", len(keys))
	}
}

func TestLoadRejectsWeakAndUnknownKeys(t *testing.T) {
	ctx := context.Background()
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.MarshalPKCS8PrivateKey(weak)
	for name, row := range map[string]store.SigningKey{
		"1024-bit RSA":     {KID: "weak", Alg: AlgRS256, PrivateKey: der},
		"RSA key as ES256": {KID: "mix", Alg: AlgES256, PrivateKey: der},
		"unsupported alg":  {KID: "odd", Alg: "PS256", PrivateKey: der},
	} {
		s, st := newSvc(t)
		if err := st.RotateSigningKey(ctx, row); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := s.JWKS(ctx); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}
