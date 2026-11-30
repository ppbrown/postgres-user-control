// Package config loads and validates the JSON configuration file, and builds
// the identity provider it selects.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"

	"bolthole.com/postgres-user-control/internal/auth"
	"bolthole.com/postgres-user-control/internal/auth/entra"
	"bolthole.com/postgres-user-control/internal/auth/google"
	"bolthole.com/postgres-user-control/internal/postgres"
)

// DefaultPath is where the configuration is mounted in a container.
const DefaultPath = "/run/secrets/postgres-user-control/config.json"

// SelfSignedCNEnv names the environment variable that supplies
// self_signed_cn when the file sets no TLS option.
const SelfSignedCNEnv = "SELF_SIGNED_CN"

// Config is the whole configuration file. At most one of Entra and Google is
// set; which one is present selects the identity provider. With neither,
// ProxyIP (proxy mode) or DeveloperEmail (developer mode) must be set.
type Config struct {
	UserDomain    string         `json:"user_domain"`
	SessionSecret string         `json:"session_secret"`
	Entra         *entra.Config  `json:"entra"`
	Google        *google.Config `json:"google"`
	// ProxyIP, when set, makes the app accept requests only from this IP
	// address (except /healthz). Without entra or google, it also enables
	// proxy mode: the proxy authenticates operators and passes their email
	// in the X-Forwarded-Email header.
	ProxyIP string `json:"proxy_ip"`
	// MonitorIP, when set, makes the app accept /healthz requests only from
	// this IP address.
	MonitorIP string `json:"monitor_ip"`
	// AllowedEmails and AllowedGroup, when set, limit which authenticated
	// operators may use the app; an operator matching either is allowed.
	// AllowedEmails works with entra, google, or proxy mode. AllowedGroup
	// needs entra (the group's object ID) or google (the group's email).
	AllowedEmails []string `json:"allowed_emails"`
	AllowedGroup  string   `json:"allowed_group"`
	// DeveloperEmail, when set, enables developer mode: every request is
	// signed in as this email, with no identity provider. It requires
	// DummyServers.
	DeveloperEmail string                  `json:"developer_email"`
	DummyServers   bool                    `json:"dummy_servers"`
	Roles          []string                `json:"roles"`
	Servers        []postgres.ServerConfig `json:"servers"`
	// SelfSignedCN, when set, makes the app serve HTTPS with a certificate
	// for this hostname, generated in memory at startup.
	SelfSignedCN string `json:"self_signed_cn"`
	// TLSCertFile, when set, makes the app serve HTTPS with the certificate
	// chain and private key in this PEM file.
	TLSCertFile string `json:"tls_cert_file"`
	// LetsEncryptHost, when set, makes the app serve HTTPS with a
	// Let's Encrypt certificate for this hostname, obtained and renewed
	// automatically.
	LetsEncryptHost string `json:"letsencrypt_host"`
}

// Load reads and validates the configuration file at path.
func Load(path string) (Config, error) {
	value, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration file: %w", err)
	}
	var config Config
	if err := json.Unmarshal(value, &config); err != nil {
		return Config{}, errors.New("invalid JSON configuration")
	}
	var legacy struct {
		Entra struct {
			SessionSecret string `json:"session_secret"`
		} `json:"entra"`
	}
	if json.Unmarshal(value, &legacy) == nil && legacy.Entra.SessionSecret != "" {
		return Config{}, errors.New("move entra.session_secret to a top-level session_secret")
	}
	// SELF_SIGNED_CN acts as self_signed_cn when the file sets no TLS option,
	// so a deployment can default to HTTPS without editing the file.
	if cn := os.Getenv(SelfSignedCNEnv); cn != "" && config.SelfSignedCN == "" && config.TLSCertFile == "" && config.LetsEncryptHost == "" {
		config.SelfSignedCN = cn
	}
	if err := config.validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (c *Config) validate() error {
	if !validUserDomain(c.UserDomain) {
		return errors.New("user_domain must be a domain name such as example.com")
	}
	c.UserDomain = strings.ToLower(c.UserDomain)
	tlsSources := 0
	for _, set := range []string{c.SelfSignedCN, c.TLSCertFile, c.LetsEncryptHost} {
		if set != "" {
			tlsSources++
		}
	}
	if tlsSources > 1 {
		return errors.New("configure only one of self_signed_cn, tls_cert_file, or letsencrypt_host")
	}
	if c.SelfSignedCN != "" {
		if !validDNSName(c.SelfSignedCN, 1) {
			return errors.New("self_signed_cn must be a hostname such as control.example.com")
		}
		c.SelfSignedCN = strings.ToLower(c.SelfSignedCN)
	}
	if c.LetsEncryptHost != "" {
		if !validDNSName(c.LetsEncryptHost, 2) {
			return errors.New("letsencrypt_host must be a public hostname such as control.example.com")
		}
		c.LetsEncryptHost = strings.ToLower(c.LetsEncryptHost)
	}
	// session_secret is optional: without it, a random key is generated at
	// startup.
	if c.SessionSecret != "" {
		if _, err := auth.ParseSessionSecret(c.SessionSecret); err != nil {
			return err
		}
	}
	for _, setting := range []struct {
		name  string
		value *string
	}{{"proxy_ip", &c.ProxyIP}, {"monitor_ip", &c.MonitorIP}} {
		if *setting.value == "" {
			continue
		}
		ip := net.ParseIP(*setting.value)
		if ip == nil {
			return errors.New(setting.name + " must be a single IP address such as 10.0.0.5")
		}
		*setting.value = ip.String()
	}
	if c.DeveloperEmail != "" {
		local, domain, ok := strings.Cut(c.DeveloperEmail, "@")
		if !ok || local == "" || strings.ContainsAny(local, " \t") || !validDNSName(domain, 1) {
			return errors.New("developer_email must be an email address such as user@example.com")
		}
		if !c.DummyServers {
			return errors.New("developer_email requires dummy_servers to be true")
		}
		if c.Entra != nil || c.Google != nil || c.ProxyIP != "" {
			return errors.New("developer_email cannot be combined with entra, google, or proxy_ip")
		}
		if len(c.AllowedEmails) > 0 || c.AllowedGroup != "" {
			return errors.New("developer_email cannot be combined with allowed_emails or allowed_group")
		}
	}
	for i, email := range c.AllowedEmails {
		local, domain, ok := strings.Cut(email, "@")
		if !ok || local == "" || strings.ContainsAny(local, " \t") || !validDNSName(domain, 1) {
			return fmt.Errorf("allowed_emails entry %q must be an email address such as user@example.com", email)
		}
		c.AllowedEmails[i] = strings.ToLower(email)
	}
	if c.AllowedGroup != "" && c.Entra == nil && c.Google == nil {
		return errors.New("allowed_group requires an entra or google block")
	}
	c.AllowedGroup = strings.ToLower(c.AllowedGroup)
	switch {
	case c.Entra != nil && c.Google != nil:
		return errors.New("configure only one identity provider: entra or google")
	case c.Entra != nil:
		if err := c.Entra.Validate(); err != nil {
			return err
		}
		if c.AllowedGroup != "" {
			if err := entra.ValidGroup(c.AllowedGroup); err != nil {
				return err
			}
		}
	case c.Google != nil:
		c.Google.HostedDomain = c.UserDomain
		if err := c.Google.Validate(); err != nil {
			return err
		}
		if c.AllowedGroup != "" {
			if err := google.ValidGroup(c.AllowedGroup); err != nil {
				return err
			}
		}
	case c.ProxyIP != "":
		// Proxy mode: the proxy at ProxyIP authenticates operators.
	case c.DeveloperEmail != "":
		// Developer mode: every request is signed in as DeveloperEmail.
	default:
		return errors.New("configure an identity provider: an entra or google block is required, or set proxy_ip or developer_email")
	}

	if c.DummyServers {
		return nil
	}
	if len(c.Roles) == 0 {
		return errors.New("roles must contain at least one role")
	}
	seenRoles := make(map[string]bool, len(c.Roles))
	for _, role := range c.Roles {
		key := strings.ToLower(role)
		if role == "" || strings.TrimSpace(role) != role || key == "none" || key == "disabled" || seenRoles[key] {
			return fmt.Errorf("invalid or duplicate role %q", role)
		}
		seenRoles[key] = true
	}
	if len(c.Servers) == 0 {
		return errors.New("servers must contain at least one server")
	}
	seen := make(map[string]bool, len(c.Servers))
	for _, server := range c.Servers {
		if server.Name == "" {
			return errors.New("each server requires a name")
		}
		if server.Hostname == "" || server.ConnectionUser == "" || server.Password == "" {
			return errors.New("each server requires hostname, connection_user, and password when dummy_servers is false")
		}
		if seen[server.Name] {
			return fmt.Errorf("duplicate server name %q", server.Name)
		}
		seen[server.Name] = true
	}
	return nil
}

// NewProvider builds the identity provider the configuration selects.
func NewProvider(c Config) (auth.Provider, error) {
	switch {
	case c.Entra != nil:
		return entra.New(*c.Entra)
	case c.Google != nil:
		return google.New(*c.Google)
	default:
		return nil, errors.New("no identity provider is configured")
	}
}

// NewAuth builds the sign-in service for the configuration.
func NewAuth(c Config) (*auth.Service, error) {
	if c.DeveloperEmail != "" {
		return auth.NewDeveloperService(c.DeveloperEmail, c.SessionSecret)
	}
	var service *auth.Service
	var err error
	if c.ProxyMode() {
		service, err = auth.NewProxyService(c.SessionSecret)
	} else {
		var provider auth.Provider
		if provider, err = NewProvider(c); err != nil {
			return nil, err
		}
		service, err = auth.NewService(provider, c.SessionSecret)
	}
	if err != nil {
		return nil, err
	}
	service.SetAccess(auth.Access{Emails: c.AllowedEmails, Group: c.AllowedGroup})
	return service, nil
}

// SameAuth reports whether two configurations have identical sign-in
// settings. Sign-in settings cannot change without a restart.
func SameAuth(a, b Config) bool {
	return a.SessionSecret == b.SessionSecret && a.ProxyIP == b.ProxyIP && a.DeveloperEmail == b.DeveloperEmail &&
		a.AllowedGroup == b.AllowedGroup && slices.Equal(a.AllowedEmails, b.AllowedEmails) &&
		equal(a.Entra, b.Entra) && equal(a.Google, b.Google)
}

// ProxyMode reports whether operators are authenticated by the proxy at
// ProxyIP instead of by the app's own SSO.
func (c Config) ProxyMode() bool {
	return c.ProxyIP != "" && c.Entra == nil && c.Google == nil
}

func equal[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// validUserDomain accepts a bare DNS name: dot-separated labels of letters,
// digits, and inner hyphens, with at least two labels.
func validUserDomain(domain string) bool {
	return validDNSName(domain, 2)
}

// validDNSName accepts dot-separated labels of letters, digits, and inner
// hyphens, with at least minLabels labels.
func validDNSName(domain string, minLabels int) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
