package authn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/daniel-garcia/k8s-issuer-auth/pkg/config"
)

// Identity represents an authenticated Kubernetes service account.
type Identity struct {
	ClusterName string `json:"clusterName"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	Namespace   string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
}

// Verifier validates JWT tokens from trusted Kubernetes issuers.
type Verifier struct {
	audience string
	mu       sync.RWMutex
	issuers  map[string]*issuerEntry
}

type issuerEntry struct {
	name       string
	verifier   *oidc.IDTokenVerifier
	allowedSAs map[string]bool // "namespace/name" → true; nil means allow all
}

// NewVerifier creates a Verifier from the given config. It initialises OIDC
// providers / JWKS key sets for each trusted issuer.
func NewVerifier(ctx context.Context, cfg *config.Config) (*Verifier, error) {
	v := &Verifier{
		audience: cfg.Server.Audience,
		issuers:  make(map[string]*issuerEntry, len(cfg.TrustedIssuers)),
	}

	for _, ti := range cfg.TrustedIssuers {
		entry, err := newIssuerEntry(ctx, ti, cfg.Server.Audience)
		if err != nil {
			return nil, fmt.Errorf("initializing issuer %q (%s): %w", ti.Name, ti.IssuerURL, err)
		}
		v.issuers[ti.IssuerURL] = entry
		slog.Info("registered trusted issuer", "name", ti.Name, "issuer", ti.IssuerURL)
	}
	return v, nil
}

func newIssuerEntry(ctx context.Context, ti config.TrustedIssuer, audience string) (*issuerEntry, error) {
	httpClient, err := httpClientForIssuer(ti)
	if err != nil {
		return nil, err
	}
	ctx = oidc.ClientContext(ctx, httpClient)

	oidcConfig := &oidc.Config{
		ClientID: audience,
	}

	var verifier *oidc.IDTokenVerifier

	if ti.JWKSURL != "" {
		// Direct JWKS — skip OIDC discovery. Lazy: no network call now.
		keySet := oidc.NewRemoteKeySet(ctx, ti.JWKSURL)
		verifier = oidc.NewVerifier(ti.IssuerURL, keySet, oidcConfig)
		slog.Info("using direct JWKS URL", "issuer", ti.IssuerURL, "jwks", ti.JWKSURL)
	} else {
		// Standard OIDC discovery (hits network now).
		provider, err := oidc.NewProvider(ctx, ti.IssuerURL)
		if err != nil {
			return nil, fmt.Errorf("OIDC discovery: %w", err)
		}
		verifier = provider.Verifier(oidcConfig)
	}

	var allowedSAs map[string]bool
	if len(ti.AllowedServiceAccounts) > 0 {
		allowedSAs = make(map[string]bool, len(ti.AllowedServiceAccounts))
		for _, sa := range ti.AllowedServiceAccounts {
			allowedSAs[sa.Key()] = true
		}
	}

	return &issuerEntry{
		name:       ti.Name,
		verifier:   verifier,
		allowedSAs: allowedSAs,
	}, nil
}

func httpClientForIssuer(ti config.TrustedIssuer) (*http.Client, error) {
	if ti.CABundle == "" {
		return http.DefaultClient, nil
	}
	caCert, err := os.ReadFile(ti.CABundle)
	if err != nil {
		return nil, fmt.Errorf("reading CA bundle %s: %w", ti.CABundle, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("CA bundle %s contains no valid certificates", ti.CABundle)
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}, nil
}

// Authenticate validates a bearer token and returns the caller's identity.
// Errors are intentionally generic to avoid leaking information to attackers.
func (v *Verifier) Authenticate(ctx context.Context, rawToken string) (*Identity, error) {
	if rawToken == "" {
		return nil, fmt.Errorf("missing token")
	}

	issuerURL, err := extractIssuer(rawToken)
	if err != nil {
		slog.Warn("failed to extract issuer from token", "error", err)
		return nil, fmt.Errorf("invalid token")
	}

	v.mu.RLock()
	entry, ok := v.issuers[issuerURL]
	v.mu.RUnlock()
	if !ok {
		slog.Warn("untrusted issuer", "issuer", issuerURL)
		return nil, fmt.Errorf("untrusted issuer")
	}

	idToken, err := entry.verifier.Verify(ctx, rawToken)
	if err != nil {
		slog.Warn("token verification failed", "issuer", issuerURL, "error", err)
		return nil, fmt.Errorf("token verification failed")
	}

	// Parse K8s-specific claims.
	var claims struct {
		Sub        string `json:"sub"`
		Kubernetes struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				Name string `json:"name"`
			} `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if err := idToken.Claims(&claims); err != nil {
		slog.Warn("failed to parse claims", "error", err)
		return nil, fmt.Errorf("invalid token claims")
	}

	ns := claims.Kubernetes.Namespace
	saName := claims.Kubernetes.ServiceAccount.Name

	// Fallback: parse subject "system:serviceaccount:<ns>:<name>"
	if ns == "" || saName == "" {
		ns, saName = parseSubject(claims.Sub)
	}
	if ns == "" || saName == "" {
		slog.Warn("cannot determine service account from token", "sub", claims.Sub)
		return nil, fmt.Errorf("invalid token claims")
	}

	// Check allow-list.
	if entry.allowedSAs != nil {
		key := ns + "/" + saName
		if !entry.allowedSAs[key] {
			slog.Warn("service account not allowed", "issuer", issuerURL, "sa", key)
			return nil, fmt.Errorf("service account not permitted")
		}
	}

	return &Identity{
		ClusterName:    entry.name,
		Issuer:         issuerURL,
		Subject:        claims.Sub,
		Namespace:      ns,
		ServiceAccount: saName,
	}, nil
}

// extractIssuer decodes the JWT payload (without verification) to read the
// "iss" claim so we can route to the correct verifier.
func extractIssuer(token string) (string, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decoding JWT payload: %w", err)
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", fmt.Errorf("unmarshaling JWT payload: %w", err)
	}
	if c.Iss == "" {
		return "", fmt.Errorf("JWT has no iss claim")
	}
	return c.Iss, nil
}

// parseSubject extracts namespace and name from "system:serviceaccount:ns:name".
func parseSubject(sub string) (namespace, name string) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(sub, prefix) {
		return "", ""
	}
	parts := strings.SplitN(sub[len(prefix):], ":", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return parts[0], parts[1]
}
