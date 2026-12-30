package identity

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	MaxTokenBytes        = 32 * 1024
	maxJWKSBytes         = 1024 * 1024
	defaultClockSkew     = 60 * time.Second
	defaultJWKSCache     = 5 * time.Minute
	defaultHTTPTimeout   = 10 * time.Second
	maxAssuranceValues   = 16
	maxAssuranceClaims   = 32
	maxAssuranceBytes    = 256
	maxAuthenticationAge = 24 * time.Hour
)

var ErrInvalidOIDCToken = errors.New("OIDC access token is invalid")

type Config struct {
	Issuer               string
	Audience             string
	AuthorizedParty      string
	JWKSURL              string
	UsernameClaim        string
	AllowInsecureHTTP    bool
	RequiredACRValues    []string
	RequiredAMRValues    []string
	MaxAuthenticationAge time.Duration
	ClockSkew            time.Duration
	JWKSCacheTTL         time.Duration
	HTTPClient           *http.Client
	Now                  func() time.Time
	OnJWKSFetch          func()
}

type Principal struct {
	Issuer          string
	Subject         string
	Username        string
	Groups          []string
	AuthenticatedAt time.Time
}

type OIDCAuthenticator struct {
	issuer               string
	audience             string
	authorizedParty      string
	jwksURL              string
	usernameClaim        string
	requiredACR          map[string]struct{}
	requiredAMR          map[string]struct{}
	maxAuthenticationAge time.Duration
	clockSkew            time.Duration
	cacheTTL             time.Duration
	httpClient           *http.Client
	now                  func() time.Time
	onJWKSFetch          func()

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	keysUntil time.Time
}

func (a *OIDCAuthenticator) ConfiguredIssuer() string {
	return a.issuer
}

func NewOIDCAuthenticator(cfg Config) (*OIDCAuthenticator, error) {
	issuer, err := validateEndpoint("issuer", cfg.Issuer, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	jwksURL, err := validateEndpoint("JWKS URL", cfg.JWKSURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	issuerURL, _ := url.Parse(issuer)
	parsedJWKSURL, _ := url.Parse(jwksURL)
	if issuerURL.Scheme != parsedJWKSURL.Scheme || issuerURL.Host != parsedJWKSURL.Host {
		return nil, errors.New("OIDC JWKS URL must use the issuer origin")
	}
	audience := strings.TrimSpace(cfg.Audience)
	if audience == "" {
		return nil, errors.New("OIDC audience is required")
	}
	authorizedParty := strings.TrimSpace(cfg.AuthorizedParty)
	if authorizedParty == "" {
		return nil, errors.New("OIDC authorized party is required")
	}
	usernameClaim := strings.TrimSpace(cfg.UsernameClaim)
	if usernameClaim == "" {
		usernameClaim = "preferred_username"
	}
	if len(usernameClaim) > 128 || strings.ContainsAny(usernameClaim, "\x00\r\n") {
		return nil, errors.New("OIDC username claim is invalid")
	}
	requiredACR, err := exactAssurancePolicy(cfg.RequiredACRValues)
	if err != nil {
		return nil, err
	}
	requiredAMR, err := exactAssurancePolicy(cfg.RequiredAMRValues)
	if err != nil {
		return nil, err
	}
	if len(requiredACR) == 0 && len(requiredAMR) == 0 {
		return nil, errors.New("OIDC authentication assurance policy is required")
	}
	if cfg.MaxAuthenticationAge < time.Second || cfg.MaxAuthenticationAge > maxAuthenticationAge || cfg.MaxAuthenticationAge%time.Second != 0 {
		return nil, errors.New("OIDC authentication assurance policy is invalid")
	}
	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = defaultClockSkew
	}
	if clockSkew > 5*time.Minute {
		return nil, errors.New("OIDC clock skew must not exceed 5 minutes")
	}
	cacheTTL := cfg.JWKSCacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultJWKSCache
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &OIDCAuthenticator{
		issuer:               issuer,
		audience:             audience,
		authorizedParty:      authorizedParty,
		jwksURL:              jwksURL,
		usernameClaim:        usernameClaim,
		requiredACR:          requiredACR,
		requiredAMR:          requiredAMR,
		maxAuthenticationAge: cfg.MaxAuthenticationAge,
		clockSkew:            clockSkew,
		cacheTTL:             cacheTTL,
		httpClient:           client,
		now:                  now,
		onJWKSFetch:          cfg.OnJWKSFetch,
		keys:                 map[string]*rsa.PublicKey{},
	}, nil
}

func exactAssurancePolicy(values []string) (map[string]struct{}, error) {
	if len(values) > maxAssuranceValues {
		return nil, errors.New("OIDC authentication assurance policy is invalid")
	}
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !exactAssuranceValue(value) {
			return nil, errors.New("OIDC authentication assurance policy is invalid")
		}
		if _, duplicate := result[value]; duplicate {
			return nil, errors.New("OIDC authentication assurance policy is invalid")
		}
		result[value] = struct{}{}
	}
	return result, nil
}

func exactAssuranceValue(value string) bool {
	if len(value) == 0 || len(value) > maxAssuranceBytes {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func (a *OIDCAuthenticator) Authenticate(ctx context.Context, token string) (Principal, error) {
	if len(token) == 0 || len(token) > MaxTokenBytes {
		return Principal{}, ErrInvalidOIDCToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Principal{}, ErrInvalidOIDCToken
	}
	for _, part := range parts {
		if part == "" || !base64URLString(part) {
			return Principal{}, ErrInvalidOIDCToken
		}
	}
	var header jwtHeader
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "RS256" || strings.TrimSpace(header.KID) == "" || (header.Type != "" && header.Type != "JWT" && header.Type != "at+jwt") {
		return Principal{}, ErrInvalidOIDCToken
	}
	var claims map[string]json.RawMessage
	if err := decodeSegment(parts[1], &claims); err != nil {
		return Principal{}, ErrInvalidOIDCToken
	}
	key, err := a.signingKey(ctx, header.KID)
	if err != nil {
		return Principal{}, ErrInvalidOIDCToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, ErrInvalidOIDCToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return Principal{}, ErrInvalidOIDCToken
	}

	issuer, ok := stringClaim(claims, "iss")
	if !ok || issuer != a.issuer {
		return Principal{}, ErrInvalidOIDCToken
	}
	audiences, ok := audienceValues(claims["aud"])
	if !ok || !contains(audiences, a.audience) {
		return Principal{}, ErrInvalidOIDCToken
	}
	authorizedParty, ok := stringClaim(claims, "azp")
	if !ok || authorizedParty != a.authorizedParty {
		return Principal{}, ErrInvalidOIDCToken
	}
	subject, ok := stringClaim(claims, "sub")
	if !ok {
		return Principal{}, ErrInvalidOIDCToken
	}
	username, ok := stringClaim(claims, a.usernameClaim)
	username = strings.ToLower(strings.TrimSpace(username))
	if !ok || !validUsername(username) {
		return Principal{}, ErrInvalidOIDCToken
	}

	now := a.now().UTC()
	expiresAt, ok := numericDate(claims["exp"])
	if !ok || !expiresAt.After(now.Add(-a.clockSkew)) {
		return Principal{}, ErrInvalidOIDCToken
	}
	if raw, present := claims["nbf"]; present {
		notBefore, valid := numericDate(raw)
		if !valid || notBefore.After(now.Add(a.clockSkew)) {
			return Principal{}, ErrInvalidOIDCToken
		}
	}
	if raw, present := claims["iat"]; present {
		issuedAt, valid := numericDate(raw)
		if !valid || issuedAt.After(now.Add(a.clockSkew)) {
			return Principal{}, ErrInvalidOIDCToken
		}
	}
	authenticatedAt, valid := a.validAuthenticationAssurance(claims, now)
	if !valid {
		return Principal{}, ErrInvalidOIDCToken
	}
	groups, valid := exactGroupClaimValues(claims["groups"])
	if _, present := claims["groups"]; present && !valid {
		return Principal{}, ErrInvalidOIDCToken
	}
	return Principal{Issuer: issuer, Subject: subject, Username: username, Groups: groups, AuthenticatedAt: authenticatedAt}, nil
}

func (a *OIDCAuthenticator) validAuthenticationAssurance(claims map[string]json.RawMessage, now time.Time) (time.Time, bool) {
	acr, acrPresent := stringClaim(claims, "acr")
	_, acrClaimPresent := claims["acr"]
	if acrClaimPresent && (!acrPresent || !exactAssuranceValue(acr)) {
		return time.Time{}, false
	}
	if len(a.requiredACR) > 0 {
		if !acrPresent {
			return time.Time{}, false
		}
		if _, allowed := a.requiredACR[acr]; !allowed {
			return time.Time{}, false
		}
	}

	amr, amrPresent := exactAssuranceClaimValues(claims["amr"])
	if _, present := claims["amr"]; present && !amrPresent {
		return time.Time{}, false
	}
	if len(a.requiredAMR) > 0 {
		if !amrPresent {
			return time.Time{}, false
		}
		for required := range a.requiredAMR {
			if _, present := amr[required]; !present {
				return time.Time{}, false
			}
		}
	}

	authenticatedAt, valid := nonNegativeNumericDateSeconds(claims["auth_time"])
	if !valid {
		return time.Time{}, false
	}
	if authenticatedAt > now.Add(a.clockSkew).Unix() {
		return time.Time{}, false
	}
	oldestAccepted := now.Add(-a.clockSkew).Add(-a.maxAuthenticationAge).Unix()
	if authenticatedAt < oldestAccepted {
		return time.Time{}, false
	}
	return time.Unix(authenticatedAt, 0).UTC(), true
}

func exactAssuranceClaimValues(raw json.RawMessage) (map[string]struct{}, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 || len(values) > maxAssuranceClaims {
		return nil, false
	}
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !exactAssuranceValue(value) {
			return nil, false
		}
		if _, duplicate := result[value]; duplicate {
			return nil, false
		}
		result[value] = struct{}{}
	}
	return result, true
}

func exactGroupClaimValues(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil || len(values) > maxAssuranceClaims {
		return nil, false
	}
	result := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		if !exactAssuranceValue(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, false
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result, true
}

func nonNegativeNumericDateSeconds(raw json.RawMessage) (int64, bool) {
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return 0, false
	}
	seconds, err := number.Int64()
	if err != nil || seconds < 0 {
		return 0, false
	}
	return seconds, true
}

func (a *OIDCAuthenticator) signingKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keysUntil.IsZero() || !a.keysUntil.After(a.now()) {
		if err := a.reloadKeys(ctx); err != nil {
			return nil, err
		}
	}
	if key := a.keys[kid]; key != nil {
		return key, nil
	}
	if err := a.reloadKeys(ctx); err != nil {
		return nil, err
	}
	key := a.keys[kid]
	if key == nil {
		return nil, errors.New("OIDC signing key is unavailable")
	}
	return key, nil
}

func (a *OIDCAuthenticator) reloadKeys(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.jwksURL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	response, err := a.httpClient.Do(request)
	if a.onJWKSFetch != nil {
		a.onJWKSFetch()
	}
	if err != nil {
		return errors.New("OIDC signing keys are unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("OIDC signing keys are unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxJWKSBytes+1))
	if err != nil || len(data) > maxJWKSBytes {
		return errors.New("OIDC signing keys are unavailable")
	}
	var document jwksDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return errors.New("OIDC signing keys are invalid")
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, jwk := range document.Keys {
		if jwk.KTY != "RSA" || strings.TrimSpace(jwk.KID) == "" || (jwk.Use != "" && jwk.Use != "sig") || (jwk.Alg != "" && jwk.Alg != "RS256") {
			continue
		}
		key, err := rsaPublicKey(jwk)
		if err == nil {
			keys[jwk.KID] = key
		}
	}
	if len(keys) == 0 {
		return errors.New("OIDC signing keys are invalid")
	}
	a.keys = keys
	a.keysUntil = a.now().Add(a.cacheTTL)
	return nil
}

type jwtHeader struct {
	Alg  string `json:"alg"`
	KID  string `json:"kid"`
	Type string `json:"typ"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KTY string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	KID string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func rsaPublicKey(value jwk) (*rsa.PublicKey, error) {
	modulus, err := base64.RawURLEncoding.DecodeString(value.N)
	if err != nil || len(modulus) < 256 || len(modulus) > 1024 {
		return nil, errors.New("invalid RSA modulus")
	}
	exponentBytes, err := base64.RawURLEncoding.DecodeString(value.E)
	if err != nil || len(exponentBytes) == 0 || len(exponentBytes) > 4 {
		return nil, errors.New("invalid RSA exponent")
	}
	exponent := new(big.Int).SetBytes(exponentBytes)
	if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > int64(^uint(0)>>1) {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(exponent.Int64())}, nil
}

func validateEndpoint(name string, value string, allowInsecureHTTP bool) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("OIDC %s is required", name)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != value {
		return "", fmt.Errorf("OIDC %s is invalid", name)
	}
	if parsed.Scheme != "https" && !(allowInsecureHTTP && parsed.Scheme == "http") {
		return "", fmt.Errorf("OIDC %s must use HTTPS", name)
	}
	return value, nil
}

func decodeSegment(segment string, target any) error {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func base64URLString(value string) bool {
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

func stringClaim(claims map[string]json.RawMessage, name string) (string, bool) {
	var value string
	if err := json.Unmarshal(claims[name], &value); err != nil || strings.TrimSpace(value) == "" {
		return "", false
	}
	return value, true
}

func audienceValues(raw json.RawMessage) ([]string, bool) {
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}, true
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil || len(many) == 0 {
		return nil, false
	}
	for _, value := range many {
		if strings.TrimSpace(value) == "" {
			return nil, false
		}
	}
	return many, true
}

func numericDate(raw json.RawMessage) (time.Time, bool) {
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return time.Time{}, false
	}
	seconds, err := number.Int64()
	if err != nil || seconds <= 0 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0).UTC(), true
}

func validUsername(value string) bool {
	if value == "" || len(value) > 320 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
