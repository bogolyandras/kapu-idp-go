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
