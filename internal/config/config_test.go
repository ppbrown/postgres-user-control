package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bolthole.com/postgres-user-control/internal/auth/entra"
	"bolthole.com/postgres-user-control/internal/auth/google"
	"bolthole.com/postgres-user-control/internal/postgres"
)

var testSessionSecret = base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

func testEntra() *entra.Config {
	return &entra.Config{TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "client-id", ClientSecret: "client-secret"}
}

func testServers() []postgres.ServerConfig {
	return []postgres.ServerConfig{
		{Name: "fakeprod", Hostname: "postgres-prod.example.com", ConnectionUser: "prod-user", Password: "prod-password"},
		{Name: "fakeqa", Hostname: "postgres-qa.example.com", ConnectionUser: "qa-user", Password: "qa-password"},
	}
}

// validConfig is a complete live-mode configuration; tests change one part.
func validConfig() Config {
	return Config{
		UserDomain: "your.org", SessionSecret: testSessionSecret, Entra: testEntra(),
		Roles: []string{"admin", "readwrite", "readonly"}, Servers: testServers(),
	}
}

func writeConfigFile(t *testing.T, value []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, value, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, config any) (Config, error) {
	t.Helper()
	value, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return Load(writeConfigFile(t, value))
}

func TestCombinedJSONConfig(t *testing.T) {
	config := map[string]any{
		"user_domain":    "Your.Org",
		"session_secret": testSessionSecret,
		"entra": map[string]string{
			"tenant_id": "11111111-1111-1111-1111-111111111111",
			"client_id": "client-id", "client_secret": "client-secret",
		},
		"servers": testServers(),
		"roles":   []string{"admin", "readwrite", "readonly"},
	}
	loaded, err := load(t, config)
	if err != nil {
		t.Fatalf("combined JSON config: %v", err)
	}
	if len(loaded.Servers) != 2 || loaded.Servers[0].Name != "fakeprod" {
		t.Fatalf("server config was not loaded: %+v", loaded.Servers)
	}
	if len(loaded.Roles) != 3 || loaded.Roles[0] != "admin" {
		t.Fatalf("role config was not loaded: %+v", loaded.Roles)
	}
	if loaded.UserDomain != "your.org" {
		t.Fatalf("user_domain = %q, want lowercased your.org", loaded.UserDomain)
	}
	service, err := NewAuth(loaded)
	if err != nil {
		t.Fatalf("Entra config was not loaded: %v", err)
	}
	if service.ProviderName() != "Microsoft Entra" {
		t.Errorf("provider = %q, want Microsoft Entra", service.ProviderName())
	}
	if _, err := Load(writeConfigFile(t, []byte(`{"user_domain":"your.org","entra":{"tenant_id":"bad"},"roles":["admin"]}`))); err == nil {
		t.Fatal("incomplete config was accepted")
	}
}

func TestProviderDetection(t *testing.T) {
	googleConfig := &google.Config{ClientID: "google-client", ClientSecret: "google-secret"}

	t.Run("google", func(t *testing.T) {
		config := validConfig()
		config.Entra, config.Google = nil, googleConfig
		loaded, err := load(t, config)
		if err != nil {
			t.Fatalf("Google config: %v", err)
		}
		if loaded.Google.HostedDomain != "your.org" {
			t.Errorf("hosted domain = %q, want user_domain", loaded.Google.HostedDomain)
		}
		service, err := NewAuth(loaded)
		if err != nil || service.ProviderName() != "Google Workspace" {
			t.Fatalf("Google provider = %v, %v", service, err)
		}
	})
	t.Run("proxy mode", func(t *testing.T) {
		config := validConfig()
		config.Entra, config.ProxyIP = nil, "10.9.9.5"
		loaded, err := load(t, config)
		if err != nil || !loaded.ProxyMode() {
			t.Fatalf("proxy config = %+v, %v", loaded, err)
		}
		service, err := NewAuth(loaded)
		if err != nil || service.ProviderName() != "reverse proxy" {
			t.Fatalf("proxy service = %v, %v", service, err)
		}
	})
	t.Run("developer mode", func(t *testing.T) {
		config := validConfig()
		config.Entra, config.DummyServers, config.DeveloperEmail = nil, true, "dev@your.org"
		loaded, err := load(t, config)
		if err != nil {
			t.Fatalf("developer config: %v", err)
		}
		service, err := NewAuth(loaded)
		if err != nil || service.ProviderName() != "developer mode" {
			t.Fatalf("developer service = %v, %v", service, err)
		}
	})
	t.Run("without session secret", func(t *testing.T) {
		config := validConfig()
		config.SessionSecret = ""
		loaded, err := load(t, config)
		if err != nil {
			t.Fatalf("config without session_secret: %v", err)
		}
		if _, err := NewAuth(loaded); err != nil {
			t.Fatalf("service with generated key: %v", err)
		}
	})
	t.Run("proxy ip with sso is not proxy mode", func(t *testing.T) {
		config := validConfig()
		config.ProxyIP = "10.9.9.5"
		loaded, err := load(t, config)
		if err != nil || loaded.ProxyMode() {
			t.Fatalf("config = %+v, %v; want SSO with proxy_ip", loaded, err)
		}
	})
	for _, test := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"neither", func(c *Config) { c.Entra = nil }, "an entra or google block is required"},
		{"both", func(c *Config) { c.Google = googleConfig }, "only one identity provider"},
		{"incomplete google", func(c *Config) { c.Entra, c.Google = nil, &google.Config{ClientID: "id"} }, "google.client_id and client_secret"},
		{"short session secret", func(c *Config) { c.SessionSecret = "c2hvcnQ" }, "session_secret"},
		{"invalid proxy ip", func(c *Config) { c.Entra, c.ProxyIP = nil, "10.0.0.0/8" }, "proxy_ip"},
		{"invalid monitor ip", func(c *Config) { c.MonitorIP = "node.local" }, "monitor_ip"},
		{"invalid developer email", func(c *Config) { c.Entra, c.DummyServers, c.DeveloperEmail = nil, true, "dev" }, "developer_email must be an email"},
		{"developer email without dummy servers", func(c *Config) { c.Entra, c.DeveloperEmail = nil, "dev@your.org" }, "requires dummy_servers"},
		{"developer email with sso", func(c *Config) { c.DummyServers, c.DeveloperEmail = true, "dev@your.org" }, "cannot be combined"}} {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig()
			test.change(&config)
			if _, err := load(t, config); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want it to mention %q", err, test.want)
			}
		})
	}
}

func TestLegacySessionSecretLocationIsRejected(t *testing.T) {
	config := map[string]any{
		"user_domain": "your.org",
		"entra": map[string]string{
			"tenant_id": "11111111-1111-1111-1111-111111111111", "client_id": "client-id",
			"client_secret": "client-secret", "session_secret": testSessionSecret,
		},
		"dummy_servers": true,
	}
	if _, err := load(t, config); err == nil || !strings.Contains(err.Error(), "top-level session_secret") {
		t.Fatalf("error = %v, want a message about moving session_secret", err)
	}
}

func TestRoleConfigRejectsMissingDuplicateAndReservedRoles(t *testing.T) {
	for _, test := range []struct {
		name  string
		roles []string
	}{
		{name: "missing"},
		{name: "duplicate", roles: []string{"admin", "Admin"}},
		{name: "none reserved", roles: []string{"none"}},
		{name: "disabled reserved", roles: []string{"Disabled"}},
		{name: "blank", roles: []string{" "}},
		{name: "padded", roles: []string{" admin"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig()
			config.Roles = test.roles
			if _, err := load(t, config); err == nil {
				t.Fatal("invalid role configuration was accepted")
			}
		})
	}
}

func TestConfigFileMustExistAndContainJSON(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing configuration file was accepted")
	}
	if _, err := Load(writeConfigFile(t, []byte("{"))); err == nil {
		t.Fatal("malformed JSON was accepted")
	}
}

func TestServerConfigRejectsIncompleteAndDuplicateEntries(t *testing.T) {
	for _, test := range []struct {
		name    string
		servers []postgres.ServerConfig
	}{
		{name: "missing hostname", servers: []postgres.ServerConfig{{Name: "prod", ConnectionUser: "user", Password: "password"}}},
		{name: "missing password", servers: []postgres.ServerConfig{{Name: "prod", Hostname: "prod.example.com", ConnectionUser: "user"}}},
		{name: "duplicate name", servers: []postgres.ServerConfig{testServers()[0], testServers()[0]}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig()
			config.Servers = test.servers
			if _, err := load(t, config); err == nil {
				t.Fatal("invalid server configuration was accepted")
			}
		})
	}
}

func TestUserDomainConfig(t *testing.T) {
	for _, test := range []struct {
		domain string
		want   bool
	}{
		{"your.org", true},
		{"mail.your-org.example", true},
		{"", false},
		{"localhost", false},
		{"@your.org", false},
		{"your.org.", false},
		{"%.org", false},
		{"your_org.com", false},
		{"-your.org", false},
		{"your .org", false},
	} {
		t.Run(test.domain, func(t *testing.T) {
			for _, dummy := range []bool{false, true} {
				config := validConfig()
				config.UserDomain, config.DummyServers = test.domain, dummy
				_, err := load(t, config)
				if got := err == nil; got != test.want {
					t.Errorf("user_domain %q (dummy=%t) accepted = %t, want %t: %v", test.domain, dummy, got, test.want, err)
				}
			}
		})
	}
}

func TestSameAuth(t *testing.T) {
	base := validConfig()
	same := validConfig()
	same.Roles = []string{"other"}
	if !SameAuth(base, same) {
		t.Error("configs differing only in roles reported different auth")
	}
	for name, change := range map[string]func(*Config){
		"secret": func(c *Config) { c.SessionSecret = "other" },
		"client": func(c *Config) {
			c.Entra = &entra.Config{TenantID: c.Entra.TenantID, ClientID: "other", ClientSecret: c.Entra.ClientSecret}
		},
		"provider": func(c *Config) {
			c.Entra, c.Google = nil, &google.Config{ClientID: "id", ClientSecret: "s", HostedDomain: "your.org"}
		},
		"allowed emails": func(c *Config) { c.AllowedEmails = []string{"op@your.org"} },
		"allowed group":  func(c *Config) { c.AllowedGroup = "22222222-2222-2222-2222-222222222222" },
	} {
		changed := validConfig()
		change(&changed)
		if SameAuth(base, changed) {
			t.Errorf("%s change was not detected", name)
		}
	}
}

func TestAllowedEmailsAndGroup(t *testing.T) {
	const groupID = "22222222-2222-2222-2222-222222222222"
	googleConfig := func() Config {
		c := validConfig()
		c.Entra, c.Google = nil, &google.Config{ClientID: "id", ClientSecret: "secret"}
		return c
	}
	proxyConfig := func() Config {
		c := validConfig()
		c.Entra, c.ProxyIP = nil, "10.0.0.5"
		return c
	}
	developerConfig := func() Config {
		c := validConfig()
		c.Entra, c.DeveloperEmail, c.DummyServers = nil, "dev@your.org", true
		return c
	}
	tests := []struct {
		name   string
		config Config
		emails []string
		group  string
		ok     bool
	}{
		{"entra emails", validConfig(), []string{"Op@Your.Org"}, "", true},
		{"entra group", validConfig(), nil, groupID, true},
		{"entra group not guid", validConfig(), nil, "admins@your.org", false},
		{"google emails", googleConfig(), []string{"op@your.org"}, "", true},
		{"google group", googleConfig(), nil, "admins@your.org", true},
		{"google group not email", googleConfig(), nil, groupID, false},
		{"proxy emails", proxyConfig(), []string{"op@your.org"}, "", true},
		{"proxy group", proxyConfig(), nil, "admins@your.org", false},
		{"developer emails", developerConfig(), []string{"op@your.org"}, "", false},
		{"invalid email", validConfig(), []string{"not-an-email"}, "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.config.AllowedEmails, test.config.AllowedGroup = test.emails, test.group
			loaded, err := load(t, test.config)
			if (err == nil) != test.ok {
				t.Fatalf("Load() error = %v, want ok %v", err, test.ok)
			}
			if err != nil {
				return
			}
			for _, email := range loaded.AllowedEmails {
				if email != strings.ToLower(email) {
					t.Fatalf("allowed email %q was not lowercased", email)
				}
			}
			if _, err := NewAuth(loaded); err != nil {
				t.Fatalf("NewAuth() error = %v", err)
			}
		})
	}
}
