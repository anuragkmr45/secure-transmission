package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	ActorTypeUser     = "user"
	ActorTypeAPIToken = "api_token"
	ActorTypeNode     = "node"
	ActorTypeSystem   = "system"

	AuthenticationMethodLocalSession = "local_session"
	AuthenticationMethodOIDC         = "oidc"
	AuthenticationMethodAPIToken     = "api_token"

	PasswordAlgorithmBcrypt = "bcrypt"

	sessionTokenPrefix    = "hexdns_sess"
	apiTokenPrefix        = "hexdns_tok"
	enrollmentTokenPrefix = "hexdns_enroll"
	nodeCredentialPrefix  = "hexdns_node"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrTokenInvalid       = errors.New("token is invalid")
	ErrTokenExpired       = errors.New("token is expired or revoked")
)

type Actor struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	PrincipalID string   `json:"principalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Roles       []string `json:"roles"`
	Scopes      []string `json:"scopes"`
	Permissions []string `json:"permissions"`
}

type contextKey struct{}
type authenticationContextKey struct{}

type Authentication struct {
	Method             string
	AuthenticatedAt    time.Time
	MFAAuthenticatedAt time.Time
}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, contextKey{}, actor)
}

func ActorFromContext(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(contextKey{}).(Actor)
	return actor, ok
}

func WithAuthentication(ctx context.Context, authentication Authentication) context.Context {
	return context.WithValue(ctx, authenticationContextKey{}, authentication)
}

func AuthenticationFromContext(ctx context.Context) (Authentication, bool) {
	authentication, ok := ctx.Value(authenticationContextKey{}).(Authentication)
	return authentication, ok
}

func SystemActor() Actor {
	return Actor{
		ID:          "system",
		Type:        ActorTypeSystem,
		PrincipalID: "system",
		DisplayName: "System",
		Roles:       []string{},
		Scopes:      []string{},
		Permissions: []string{},
	}
}

func HashPassword(password string) (string, string, error) {
	if len(password) < 12 {
		return "", "", fmt.Errorf("password must be at least 12 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", "", err
	}
	return string(hash), PasswordAlgorithmBcrypt, nil
}

func VerifyPassword(password string, passwordHash string, algorithm string) error {
	if strings.TrimSpace(passwordHash) == "" {
		return ErrInvalidCredentials
	}
	switch algorithm {
	case PasswordAlgorithmBcrypt:
		if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
			return ErrInvalidCredentials
		}
		return nil
	default:
		return ErrInvalidCredentials
	}
}

func NewSessionToken() (string, string, string, error) {
	return newToken(sessionTokenPrefix)
}

func NewAPIToken() (string, string, string, error) {
	return newToken(apiTokenPrefix)
}

func NewEnrollmentToken() (string, string, string, error) {
	return newToken(enrollmentTokenPrefix)
}

func NewNodeCredential() (string, string, string, error) {
	return newToken(nodeCredentialPrefix)
}

func HashBearerToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func TokenPrefix(token string) string {
	if token == "" || token != strings.TrimSpace(token) || !utf8.ValidString(token) || strings.ContainsRune(token, utf8.RuneError) || strings.ContainsFunc(token, unicode.IsControl) {
		return ""
	}
	parts := strings.Split(token, "_")
	if len(parts) < 3 {
		return ""
	}
	suffix := parts[len(parts)-1]
	if len(suffix) > 10 {
		suffix = suffix[:10]
	}
	return strings.Join(parts[:2], "_") + "_" + suffix
}

func newToken(prefix string) (raw string, tokenHash string, displayPrefix string, err error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", "", "", err
	}
	encoded := hex.EncodeToString(random)
	raw = prefix + "_" + encoded
	tokenHash = HashBearerToken(raw)
	displayPrefix = TokenPrefix(raw)
	return raw, tokenHash, displayPrefix, nil
}
