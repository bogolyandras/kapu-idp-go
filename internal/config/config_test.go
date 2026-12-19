package config

import "testing"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.Issuer != "http://localhost:8080" || c.DBPath != "kapu.db" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestLoadTrimsTrailingSlash(t *testing.T) {
	c, err := Load(env(map[string]string{"KAPU_ISSUER": "https://id.example.com/"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://id.example.com" {
		t.Fatalf("issuer = %q", c.Issuer)
	}
}

func TestLoadRejectsBadIssuer(t *testing.T) {
	for _, iss := range []string{
		"id.example.com",
		"ftp://id.example.com",
		"http://id.example.com",
		"https://id.example.com/?x=1",
		"https://id.example.com/#frag",
	} {
		if _, err := Load(env(map[string]string{"KAPU_ISSUER": iss})); err == nil {
			t.Errorf("issuer %q: expected error", iss)
		}
	}
}

func TestLoadIssuerDefaulted(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || !c.IssuerDefaulted {
		t.Fatalf("default: %+v, %v", c, err)
	}
	c, err = Load(env(map[string]string{"KAPU_ISSUER": "https://id.example.com"}))
	if err != nil || c.IssuerDefaulted {
		t.Fatalf("set: %+v, %v", c, err)
	}
}

func TestLoadAdminAddr(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || c.AdminAddr != "" {
		t.Fatalf("default: %+v, %v", c, err)
	}
	c, err = Load(env(map[string]string{"KAPU_ADMIN_ADDR": "127.0.0.1:9090"}))
	if err != nil || c.AdminAddr != "127.0.0.1:9090" {
		t.Fatalf("set: %+v, %v", c, err)
	}
}

func TestLoadTrustedProxies(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || len(c.TrustedProxies) != 0 {
		t.Fatalf("default: %+v, %v", c.TrustedProxies, err)
	}
	c, err = Load(env(map[string]string{"KAPU_TRUSTED_PROXIES": "10.0.0.5, 172.16.0.0/12 ,::1"}))
	if err != nil || len(c.TrustedProxies) != 3 || c.TrustedProxies[0].String() != "10.0.0.5/32" ||
		c.TrustedProxies[1].String() != "172.16.0.0/12" || c.TrustedProxies[2].String() != "::1/128" {
		t.Fatalf("parsed: %v, %v", c.TrustedProxies, err)
	}
	for _, v := range []string{"nonsense", "10.0.0.5/99", "0.0.0.0/0", "::/0"} {
		if _, err := Load(env(map[string]string{"KAPU_TRUSTED_PROXIES": v})); err == nil {
			t.Errorf("KAPU_TRUSTED_PROXIES=%q accepted", v)
		}
	}
}

func TestLoadSigningAlg(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || c.SigningAlg != "ES256" {
		t.Fatalf("default = %q, %v", c.SigningAlg, err)
	}
	if c, err = Load(env(map[string]string{"KAPU_SIGNING_ALG": "RS256"})); err != nil || c.SigningAlg != "RS256" {
		t.Fatalf("RS256 = %q, %v", c.SigningAlg, err)
	}
	for _, bad := range []string{"HS256", "es256", "none"} {
		if _, err := Load(env(map[string]string{"KAPU_SIGNING_ALG": bad})); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
