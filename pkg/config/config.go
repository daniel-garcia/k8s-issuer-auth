package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration for the auth server.
type Config struct {
	Server         ServerConfig    `yaml:"server"`
	TrustedIssuers []TrustedIssuer `yaml:"trustedIssuers"`
}

// ServerConfig controls the HTTP listener and expected audience.
type ServerConfig struct {
	Listen   string `yaml:"listen"`
	Audience string `yaml:"audience"`
	TLSCert  string `yaml:"tlsCert,omitempty"`
	TLSKey   string `yaml:"tlsKey,omitempty"`
}

// TrustedIssuer represents a Kubernetes cluster whose service account tokens
// we trust. The issuerURL must match the "iss" claim in the JWT.
type TrustedIssuer struct {
	Name      string `yaml:"name"`
	IssuerURL string `yaml:"issuerURL"`
	// JWKSURL overrides OIDC discovery — use this when the issuer's
	// .well-known/openid-configuration endpoint is not reachable
	// but the JWKS endpoint is (e.g., via a different URL/port).
	JWKSURL string `yaml:"jwksURL,omitempty"`
	// CABundle is the path to a PEM CA certificate file for verifying
	// TLS connections to this issuer's OIDC/JWKS endpoints.
	CABundle string `yaml:"caBundle,omitempty"`
	// AllowedServiceAccounts restricts which service accounts from this
	// issuer are permitted to authenticate. If empty, all valid tokens
	// from this issuer are accepted.
	AllowedServiceAccounts []ServiceAccountRef `yaml:"allowedServiceAccounts,omitempty"`
}

// ServiceAccountRef identifies a Kubernetes service account.
type ServiceAccountRef struct {
	Namespace string `yaml:"namespace"`
	Name      string `yaml:"name"`
}

// Key returns "namespace/name" for use in lookup maps.
func (s ServiceAccountRef) Key() string {
	return s.Namespace + "/" + s.Name
}

// Load reads and parses a YAML configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = ":8080"
	}
	if cfg.Server.Audience == "" {
		return nil, fmt.Errorf("server.audience is required")
	}
	if len(cfg.TrustedIssuers) == 0 {
		return nil, fmt.Errorf("at least one trustedIssuer is required")
	}
	for i, iss := range cfg.TrustedIssuers {
		if iss.IssuerURL == "" {
			return nil, fmt.Errorf("trustedIssuers[%d].issuerURL is required", i)
		}
		if iss.Name == "" {
			cfg.TrustedIssuers[i].Name = iss.IssuerURL
		}
	}
	return &cfg, nil
}
