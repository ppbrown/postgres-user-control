package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const defaultConfigPath = "/run/secrets/postgres-user-control/config.json"

type appConfig struct {
	Entra        authConfig     `json:"entra"`
	UserDomain   string         `json:"user_domain"`
	DummyServers bool           `json:"dummy_servers"`
	Roles        []string       `json:"roles"`
	Servers      []serverConfig `json:"servers"`
}

type serverConfig struct {
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	Port           uint16 `json:"port"`
	Database       string `json:"database"`
	ConnectionUser string `json:"connection_user"`
	Password       string `json:"password"`
}

func loadConfig(path string) (appConfig, error) {
	value, err := os.ReadFile(path)
	if err != nil {
		return appConfig{}, fmt.Errorf("read configuration file: %w", err)
	}
	var config appConfig
	if err := json.Unmarshal(value, &config); err != nil {
		return appConfig{}, errors.New("invalid JSON configuration")
	}
	if !validUserDomain(config.UserDomain) {
		return appConfig{}, errors.New("user_domain must be a domain name such as example.com")
	}
	config.UserDomain = strings.ToLower(config.UserDomain)
	if config.DummyServers {
		return config, nil
	}
	if len(config.Roles) == 0 {
		return appConfig{}, errors.New("roles must contain at least one role")
	}
	seenRoles := make(map[string]bool, len(config.Roles))
	for _, role := range config.Roles {
		key := strings.ToLower(role)
		if role == "" || strings.TrimSpace(role) != role || key == "none" || key == "disabled" || seenRoles[key] {
			return appConfig{}, fmt.Errorf("invalid or duplicate role %q", role)
		}
		seenRoles[key] = true
	}
	if len(config.Servers) == 0 {
		return appConfig{}, errors.New("servers must contain at least one server")
	}
	seen := make(map[string]bool, len(config.Servers))
	for _, server := range config.Servers {
		if server.Name == "" {
			return appConfig{}, errors.New("each server requires a name")
		}
		if server.Hostname == "" || server.ConnectionUser == "" || server.Password == "" {
			return appConfig{}, errors.New("each server requires hostname, connection_user, and password when dummy_servers is false")
		}
		if seen[server.Name] {
			return appConfig{}, fmt.Errorf("duplicate server name %q", server.Name)
		}
		seen[server.Name] = true
	}
	return config, nil
}

// validUserDomain accepts a bare DNS name: dot-separated labels of letters,
// digits, and inner hyphens, with at least two labels.
func validUserDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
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
