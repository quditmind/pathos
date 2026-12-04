package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validAPIEnv() map[string]string {
	return map[string]string{
		"GOVERNED_CODE_ENV":                "production",
		"GOVERNED_CODE_DATABASE_URL":       "postgres://x",
		"GOVERNED_CODE_REDIS_URL":          "redis://x",
		"GOVERNED_CODE_MASTER_KEY":         testKey,
		"GOVERNED_CODE_PUBLIC_URL":         "https://governedcode.example.com/",
		"GOVERNED_CODE_OIDC_ISSUER":        "https://governedcode.example.com/auth/realms/governedcode",
		"GOVERNED_CODE_OIDC_CLIENT_SECRET": "s3cret",
	}
}

func TestLoadValid(t *testing.T) {
	c, err := LoadFrom(env(validAPIEnv()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.PublicURL.String() != "https://governedcode.example.com" {
		t.Errorf("public URL not normalized: %s", c.PublicURL)
	}
	if c.OIDC.DiscoveryURL != c.OIDC.Issuer {
		t.Errorf("discovery URL should default to issuer")
	}
	if c.CurrentKeyVersion() != 1 {
		t.Errorf("want key version 1, got %d", c.CurrentKeyVersion())
	}
}

func TestLoadCollectsAllErrors(t *testing.T) {
	_, err := LoadFrom(env(map[string]string{"GOVERNED_CODE_ROLE": "bogus", "GOVERNED_CODE_ENV": "staging"}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"GOVERNED_CODE_ENV", "GOVERNED_CODE_ROLE", "GOVERNED_CODE_DATABASE_URL", "GOVERNED_CODE_MASTER_KEY"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %s: %v", want, err)
		}
	}
}

func TestProductionRequiresHTTPS(t *testing.T) {
	m := validAPIEnv()
	m["GOVERNED_CODE_PUBLIC_URL"] = "http://governedcode.example.com"
	if _, err := LoadFrom(env(m)); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https error, got %v", err)
	}
	m["GOVERNED_CODE_ENV"] = "development"
	if _, err := LoadFrom(env(m)); err != nil {
		t.Fatalf("development should allow http: %v", err)
	}
}

func TestMasterKeyValidation(t *testing.T) {
	m := validAPIEnv()
	m["GOVERNED_CODE_MASTER_KEY"] = base64.StdEncoding.EncodeToString(make([]byte, 16))
	if _, err := LoadFrom(env(m)); err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("expected key length error, got %v", err)
	}

	m["GOVERNED_CODE_MASTER_KEY"] = "v3:" + testKey
	m["GOVERNED_CODE_MASTER_KEYS_PREVIOUS"] = "v1:" + testKey + ", v2:" + testKey
	c, err := LoadFrom(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.CurrentKeyVersion() != 3 || len(c.MasterKeys) != 3 {
		t.Fatalf("want 3 keys with current v3, got %d keys, current v%d", len(c.MasterKeys), c.CurrentKeyVersion())
	}

	m["GOVERNED_CODE_MASTER_KEYS_PREVIOUS"] = "v4:" + testKey
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("previous key with higher version must be rejected")
	}
}

func TestFileVariables(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := validAPIEnv()
	delete(m, "GOVERNED_CODE_OIDC_CLIENT_SECRET")
	m["GOVERNED_CODE_OIDC_CLIENT_SECRET_FILE"] = p
	c, err := LoadFrom(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.ClientSecret != "from-file" {
		t.Fatalf("want secret from file, got %q", c.OIDC.ClientSecret)
	}
}

func TestJobsRoleDoesNotNeedWebSettings(t *testing.T) {
	base := map[string]string{
		"GOVERNED_CODE_ROLE":         "jobs",
		"GOVERNED_CODE_DATABASE_URL": "postgres://x",
		"GOVERNED_CODE_MASTER_KEY":   testKey,
	}
	if _, err := LoadFrom(env(base)); err == nil || !strings.Contains(err.Error(), "GOVERNED_CODE_PUBLIC_URL") {
		t.Fatalf("jobs role needs the public URL for notification links, got %v", err)
	}
	base["GOVERNED_CODE_PUBLIC_URL"] = "https://governedcode.example.com/"
	c, err := LoadFrom(env(base))
	if err != nil {
		t.Fatalf("jobs role should not require OIDC/Redis: %v", err)
	}
	if c.PublicURL.String() != "https://governedcode.example.com" {
		t.Fatalf("public URL not normalized: %s", c.PublicURL)
	}
}

func TestSchedulerRoleNeedsOnlyTheDatabase(t *testing.T) {
	_, err := LoadFrom(env(map[string]string{
		"GOVERNED_CODE_ROLE":         "scheduler",
		"GOVERNED_CODE_DATABASE_URL": "postgres://x",
		"GOVERNED_CODE_MASTER_KEY":   testKey,
	}))
	if err != nil {
		t.Fatalf("scheduler role: %v", err)
	}
}

func TestAggregateSettings(t *testing.T) {
	c, err := LoadFrom(env(validAPIEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.AggregateConcurrency != 4 || c.AggregateQueueWait != 10*time.Second || c.AggregateTimeout != 30*time.Second || !c.FindingRollups {
		t.Fatalf("defaults: %d %v %v %v", c.AggregateConcurrency, c.AggregateQueueWait, c.AggregateTimeout, c.FindingRollups)
	}
	m := validAPIEnv()
	m["GOVERNED_CODE_AGGREGATE_CONCURRENCY"], m["GOVERNED_CODE_AGGREGATE_TIMEOUT"], m["GOVERNED_CODE_FINDING_ROLLUPS"] = "0", "0s", "off"
	if c, err = LoadFrom(env(m)); err != nil || c.AggregateConcurrency != 0 || c.AggregateTimeout != 0 || c.FindingRollups {
		t.Fatalf("explicit values: %+v %v", c, err)
	}
	for k, v := range map[string]string{"GOVERNED_CODE_AGGREGATE_CONCURRENCY": "-1", "GOVERNED_CODE_AGGREGATE_TIMEOUT": "2h",
		"GOVERNED_CODE_AGGREGATE_QUEUE_WAIT": "-1s", "GOVERNED_CODE_FINDING_ROLLUPS": "maybe"} {
		m := validAPIEnv()
		m[k] = v
		if _, err := LoadFrom(env(m)); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s should be rejected: %v", k, v, err)
		}
	}
}

// A configuration still made of PATHOS_* variables (aliased by envcompat)
// keeps the 3.x defaults of the Keycloak names; explicit values win.
func TestLegacyDefaults(t *testing.T) {
	m := validAPIEnv()
	c, err := LoadFrom(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Realm != "governedcode" || c.OIDC.ClientID != "governedcode-web" || c.OrgGroupPrefix != "/governedcode/" {
		t.Fatalf("new defaults: %q %q %q", c.OIDC.Realm, c.OIDC.ClientID, c.OrgGroupPrefix)
	}
	m["GOVERNED_CODE_COMPAT_LEGACY_ENV"] = "1"
	if c, err = LoadFrom(env(m)); err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Realm != "pathos" || c.OIDC.ClientID != "pathos-web" || c.OrgGroupPrefix != "/pathos/" {
		t.Fatalf("legacy defaults: %q %q %q", c.OIDC.Realm, c.OIDC.ClientID, c.OrgGroupPrefix)
	}
	m["GOVERNED_CODE_KEYCLOAK_REALM"] = "custom"
	if c, err = LoadFrom(env(m)); err != nil || c.OIDC.Realm != "custom" {
		t.Fatalf("explicit realm must win: %v", err)
	}
}
