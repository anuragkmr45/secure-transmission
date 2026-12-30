package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOIDCAuthenticatorValidatesRS256AndClaims(t *testing.T) {
	key := mustRSAKey(t)
	now := time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)
	server := jwksServer(t, key, "key-1", nil)
	authenticator := mustAuthenticator(t, Config{
		Issuer:               server.URL + "/realms/hexdns",
		Audience:             "hexdns-manager",
		AuthorizedParty:      "hexdns-console",
		JWKSURL:              server.URL + "/certs",
		UsernameClaim:        "preferred_username",
		AllowInsecureHTTP:    true,
		RequiredACRValues:    []string{"urn:hexdns:assurance:mfa"},
		RequiredAMRValues:    []string{"pwd", "otp"},
		MaxAuthenticationAge: 5 * time.Minute,
		Now:                  func() time.Time { return now },
	})

	principal, err := authenticator.Authenticate(context.Background(), signedJWT(t, key, "key-1", map[string]any{
		"iss":                server.URL + "/realms/hexdns",
		"aud":                []string{"hexdns-manager", "account"},
		"azp":                "hexdns-console",
		"sub":                "subject-1",
		"preferred_username": "Admin",
		"exp":                now.Add(time.Minute).Unix(),
		"iat":                now.Unix(),
		"acr":                "urn:hexdns:assurance:mfa",
		"amr":                []string{"pwd", "otp"},
		"auth_time":          now.Unix(),
		"groups":             []string{"dns-admins", "auditors"},
	}))
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if principal.Subject != "subject-1" || principal.Username != "admin" {
		t.Fatalf("principal = %#v", principal)
	}
	if len(principal.Groups) != 2 || principal.Groups[0] != "dns-admins" || principal.Groups[1] != "auditors" {
		t.Fatalf("principal groups = %#v", principal.Groups)
	}
}

func TestOIDCAuthenticatorRefreshesJWKSOnceForKeyRotation(t *testing.T) {
	oldKey := mustRSAKey(t)
	newKey := mustRSAKey(t)
	var calls atomic.Int32
	server := jwksServer(t, oldKey, "old-key", func(call int32) (*rsa.PublicKey, string) {
		if call > 1 {
			return &newKey.PublicKey, "new-key"
		}
		return &oldKey.PublicKey, "old-key"
	})
	now := time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)
	authenticator := mustAuthenticator(t, Config{
		Issuer:               server.URL + "/realms/hexdns",
		Audience:             "hexdns-manager",
		AuthorizedParty:      "hexdns-console",
		JWKSURL:              server.URL + "/certs",
		AllowInsecureHTTP:    true,
		RequiredACRValues:    []string{"urn:hexdns:assurance:mfa"},
		RequiredAMRValues:    []string{"pwd", "otp"},
		MaxAuthenticationAge: 5 * time.Minute,
		Now:                  func() time.Time { return now },
		OnJWKSFetch:          func() { calls.Add(1) },
	})
	token := signedJWT(t, newKey, "new-key", validClaims(server.URL+"/realms/hexdns", now))
	if _, err := authenticator.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("Authenticate() after rotation error = %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("JWKS fetches = %d, want 2", calls.Load())
	}
}

func TestOIDCAuthenticatorRejectsUntrustedTokens(t *testing.T) {
	key := mustRSAKey(t)
	now := time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)
	server := jwksServer(t, key, "key-1", nil)
	authenticator := mustAuthenticator(t, Config{
		Issuer:               server.URL + "/realms/hexdns",
		Audience:             "hexdns-manager",
		AuthorizedParty:      "hexdns-console",
		JWKSURL:              server.URL + "/certs",
		AllowInsecureHTTP:    true,
		RequiredACRValues:    []string{"urn:hexdns:assurance:mfa"},
		RequiredAMRValues:    []string{"pwd", "otp"},
		MaxAuthenticationAge: 5 * time.Minute,
		Now:                  func() time.Time { return now },
	})

	tests := []struct {
		name   string
		claims map[string]any
	}{
		{name: "wrong issuer", claims: mergeClaims(validClaims("https://attacker.test", now), nil)},
		{name: "wrong audience", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"aud": "other"})},
		{name: "wrong authorized party", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"azp": "other-client"})},
		{name: "expired", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"exp": now.Add(-time.Minute).Unix()})},
		{name: "future not-before", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"nbf": now.Add(2 * time.Minute).Unix()})},
		{name: "missing username", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"preferred_username": ""})},
		{name: "malformed groups", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"groups": []any{"dns-admins", 7}})},
		{name: "duplicate groups", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"groups": []string{"dns-admins", "dns-admins"}})},
		{name: "padded group", claims: mergeClaims(validClaims(server.URL+"/realms/hexdns", now), map[string]any{"groups": []string{"dns-admins "}})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := authenticator.Authenticate(context.Background(), signedJWT(t, key, "key-1", tt.claims)); err == nil {
				t.Fatal("Authenticate() error = nil")
			}
		})
	}

	unsigned := encodeJSON(t, map[string]any{"alg": "none", "kid": "key-1"}) + "." + encodeJSON(t, validClaims(server.URL+"/realms/hexdns", now)) + "."
	if _, err := authenticator.Authenticate(context.Background(), unsigned); err == nil {
		t.Fatal("unsigned token was accepted")
	}
	if _, err := authenticator.Authenticate(context.Background(), strings.Repeat("x", MaxTokenBytes+1)); err == nil {
		t.Fatal("oversized token was accepted")
	}
}

func TestOIDCAuthenticatorRejectsInsecureProductionEndpoints(t *testing.T) {
	if _, err := NewOIDCAuthenticator(Config{
		Issuer:          "http://keycloak.test/realms/hexdns",
		Audience:        "hexdns-manager",
		AuthorizedParty: "hexdns-console",
		JWKSURL:         "http://keycloak.test/certs",
	}); err == nil {
		t.Fatal("insecure production endpoints were accepted")
	}
}

func TestOIDCAuthenticatorRequiresAuthenticationAssurancePolicy(t *testing.T) {
	_, err := NewOIDCAuthenticator(Config{
		Issuer:          "https://keycloak.test/realms/hexdns",
		Audience:        "hexdns-manager",
		AuthorizedParty: "hexdns-console",
		JWKSURL:         "https://keycloak.test/realms/hexdns/protocol/openid-connect/certs",
	})
	if err == nil || !strings.Contains(err.Error(), "authentication assurance policy") {
		t.Fatalf("NewOIDCAuthenticator() error = %v, want authentication assurance policy", err)
	}
}

func TestOIDCAuthenticatorRejectsInvalidAuthenticationAssurancePolicy(t *testing.T) {
	tooManyValues := make([]string, maxAssuranceValues+1)
	for index := range tooManyValues {
		tooManyValues[index] = fmt.Sprintf("assurance-%d", index)
	}
	base := Config{
		Issuer:               "https://keycloak.test/realms/hexdns",
		Audience:             "hexdns-manager",
		AuthorizedParty:      "hexdns-console",
		JWKSURL:              "https://keycloak.test/realms/hexdns/protocol/openid-connect/certs",
		RequiredACRValues:    []string{"urn:hexdns:assurance:mfa"},
		MaxAuthenticationAge: 5 * time.Minute,
	}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "zero maximum age", mutate: func(cfg *Config) { cfg.MaxAuthenticationAge = 0 }},
		{name: "fractional maximum age", mutate: func(cfg *Config) { cfg.MaxAuthenticationAge = 1500 * time.Millisecond }},
		{name: "maximum age above bound", mutate: func(cfg *Config) { cfg.MaxAuthenticationAge = 24*time.Hour + time.Second }},
		{name: "duplicate selector", mutate: func(cfg *Config) { cfg.RequiredACRValues = []string{"mfa", "mfa"} }},
		{name: "selector with whitespace", mutate: func(cfg *Config) { cfg.RequiredACRValues = []string{"mfa otp"} }},
		{name: "oversized selector", mutate: func(cfg *Config) { cfg.RequiredACRValues = []string{strings.Repeat("x", maxAssuranceBytes+1)} }},
		{name: "too many selectors", mutate: func(cfg *Config) { cfg.RequiredACRValues = tooManyValues }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.mutate(&cfg)
			if _, err := NewOIDCAuthenticator(cfg); err == nil || !strings.Contains(err.Error(), "authentication assurance policy") {
				t.Fatalf("NewOIDCAuthenticator() error = %v, want authentication assurance policy", err)
			}
		})
	}
}

func TestOIDCAuthenticatorValidatesAuthenticationAssuranceClaims(t *testing.T) {
	key := mustRSAKey(t)
	now := time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)
	server := jwksServer(t, key, "key-1", nil)
	authenticator := mustAuthenticator(t, Config{
		Issuer:               server.URL + "/realms/hexdns",
		Audience:             "hexdns-manager",
		AuthorizedParty:      "hexdns-console",
		JWKSURL:              server.URL + "/certs",
		AllowInsecureHTTP:    true,
		RequiredACRValues:    []string{"urn:hexdns:assurance:mfa", "1"},
		RequiredAMRValues:    []string{"pwd", "otp"},
		MaxAuthenticationAge: 5 * time.Minute,
		ClockSkew:            30 * time.Second,
		Now:                  func() time.Time { return now },
	})
	issuer := server.URL + "/realms/hexdns"
	tooManyAMR := make([]string, 33)
	for index := range tooManyAMR {
		tooManyAMR[index] = fmt.Sprintf("method-%d", index)
	}
	tests := []struct {
		name   string
		claims map[string]any
		valid  bool
	}{
		{name: "exact policy", claims: validClaims(issuer, now), valid: true},
		{name: "allowed alternate ACR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"acr": "1"}), valid: true},
		{name: "AMR order and extra method", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": []string{"otp", "hwk", "pwd"}}), valid: true},
		{name: "authentication age boundary", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": now.Add(-5*time.Minute - 30*time.Second).Unix()}), valid: true},
		{name: "missing ACR", claims: claimsWithout(validClaims(issuer, now), "acr")},
		{name: "unapproved ACR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"acr": "urn:hexdns:assurance:password"})},
		{name: "case-mismatched ACR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"acr": "URN:hexdns:assurance:mfa"})},
		{name: "malformed ACR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"acr": "urn:hexdns:assurance:mfa "})},
		{name: "oversized ACR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"acr": strings.Repeat("x", maxAssuranceBytes+1)})},
		{name: "missing AMR", claims: claimsWithout(validClaims(issuer, now), "amr")},
		{name: "missing required AMR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": []string{"pwd"}})},
		{name: "duplicate AMR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": []string{"pwd", "otp", "otp"}})},
		{name: "empty AMR", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": []string{}})},
		{name: "too many AMR values", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": tooManyAMR})},
		{name: "malformed AMR value", claims: mergeClaims(validClaims(issuer, now), map[string]any{"amr": []any{"pwd", "otp", 7}})},
		{name: "missing authentication time", claims: claimsWithout(validClaims(issuer, now), "auth_time")},
		{name: "malformed authentication time", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": "now"})},
		{name: "negative authentication time", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": -1})},
		{name: "fractional authentication time", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": float64(now.Unix()) + 0.5})},
		{name: "future authentication time", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": now.Add(31 * time.Second).Unix()})},
		{name: "stale authentication time", claims: mergeClaims(validClaims(issuer, now), map[string]any{"auth_time": now.Add(-5*time.Minute - 31*time.Second).Unix()})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			principal, err := authenticator.Authenticate(context.Background(), signedJWT(t, key, "key-1", tt.claims))
			if tt.valid {
				if err != nil {
					t.Fatalf("Authenticate() error = %v", err)
				}
				if principal.Subject != "subject-1" {
					t.Fatalf("principal = %#v", principal)
				}
				wantAuthenticatedAt := now
				if raw, ok := tt.claims["auth_time"].(int64); ok {
					wantAuthenticatedAt = time.Unix(raw, 0).UTC()
				}
				if !principal.AuthenticatedAt.Equal(wantAuthenticatedAt) {
					t.Fatalf("AuthenticatedAt = %s, want %s", principal.AuthenticatedAt, wantAuthenticatedAt)
				}
				return
			}
			if !errors.Is(err, ErrInvalidOIDCToken) {
				t.Fatalf("Authenticate() error = %v, want ErrInvalidOIDCToken", err)
			}
			if principal.Issuer != "" || principal.Subject != "" || principal.Username != "" || len(principal.Groups) != 0 || !principal.AuthenticatedAt.IsZero() {
				t.Fatalf("principal = %#v, want zero value", principal)
			}
		})
	}
}

func TestOIDCAuthenticatorSupportsACROrAMRPolicySelectors(t *testing.T) {
	key := mustRSAKey(t)
	now := time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)
	server := jwksServer(t, key, "key-1", nil)
	issuer := server.URL + "/realms/hexdns"
	tests := []struct {
		name   string
		config Config
		claims map[string]any
	}{
		{
			name:   "ACR only",
			config: Config{RequiredACRValues: []string{"urn:hexdns:assurance:mfa"}},
			claims: claimsWithout(validClaims(issuer, now), "amr"),
		},
		{
			name:   "AMR only",
			config: Config{RequiredAMRValues: []string{"pwd", "otp"}},
			claims: claimsWithout(validClaims(issuer, now), "acr"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.config
			cfg.Issuer = issuer
			cfg.Audience = "hexdns-manager"
			cfg.AuthorizedParty = "hexdns-console"
			cfg.JWKSURL = server.URL + "/certs"
			cfg.AllowInsecureHTTP = true
			cfg.MaxAuthenticationAge = 5 * time.Minute
			cfg.Now = func() time.Time { return now }
			authenticator := mustAuthenticator(t, cfg)
			if _, err := authenticator.Authenticate(context.Background(), signedJWT(t, key, "key-1", tt.claims)); err != nil {
				t.Fatalf("Authenticate() error = %v", err)
			}
		})
	}
}

func validClaims(issuer string, now time.Time) map[string]any {
	return map[string]any{
		"iss":                issuer,
		"aud":                "hexdns-manager",
		"azp":                "hexdns-console",
		"sub":                "subject-1",
		"preferred_username": "admin",
		"exp":                now.Add(time.Minute).Unix(),
		"iat":                now.Unix(),
		"acr":                "urn:hexdns:assurance:mfa",
		"amr":                []string{"pwd", "otp"},
		"auth_time":          now.Unix(),
	}
}

func mergeClaims(base map[string]any, overrides map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overrides))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range overrides {
		out[key] = value
	}
	return out
}

func claimsWithout(base map[string]any, names ...string) map[string]any {
	out := mergeClaims(base, nil)
	for _, name := range names {
		delete(out, name)
	}
	return out
}

func mustAuthenticator(t *testing.T, cfg Config) *OIDCAuthenticator {
	t.Helper()
	authenticator, err := NewOIDCAuthenticator(cfg)
	if err != nil {
		t.Fatalf("NewOIDCAuthenticator() error = %v", err)
	}
	return authenticator
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

func jwksServer(t *testing.T, key *rsa.PrivateKey, kid string, rotate func(int32) (*rsa.PublicKey, string)) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		call := calls.Add(1)
		publicKey, activeKid := &key.PublicKey, kid
		if rotate != nil {
			publicKey, activeKid = rotate(call)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaJWK(publicKey, activeKid)}})
	}))
	t.Cleanup(server.Close)
	return server
}

func rsaJWK(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func signedJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := encodeJSON(t, map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload := encodeJSON(t, claims)
	input := header + "." + payload
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func encodeJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func ExampleConfig() {
	fmt.Println("OIDC access tokens require an exact issuer and audience")
	// Output: OIDC access tokens require an exact issuer and audience
}
