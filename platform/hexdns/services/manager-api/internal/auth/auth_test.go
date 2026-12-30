package auth

import (
	"context"
	"strings"
	"testing"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, algorithm, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	if hash == "" || algorithm != PasswordAlgorithmBcrypt {
		t.Fatalf("unexpected hash metadata: hash=%q algorithm=%q", hash, algorithm)
	}
	if strings.Contains(hash, "correct horse") {
		t.Fatal("hash contains raw password material")
	}
	if err := VerifyPassword("correct horse battery staple", hash, algorithm); err != nil {
		t.Fatalf("VerifyPassword returned error: %v", err)
	}
	if err := VerifyPassword("wrong horse battery staple", hash, algorithm); err != ErrInvalidCredentials {
		t.Fatalf("wrong password error = %v", err)
	}
}

func TestHashPasswordRejectsShortPassword(t *testing.T) {
	if _, _, err := HashPassword("short"); err == nil {
		t.Fatal("expected short password to be rejected")
	}
}

func TestBearerTokenGenerationAndHashing(t *testing.T) {
	raw, tokenHash, prefix, err := NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken returned error: %v", err)
	}
	if !strings.HasPrefix(raw, "hexdns_tok_") {
		t.Fatalf("unexpected token prefix: %q", raw)
	}
	if tokenHash == "" || tokenHash == raw {
		t.Fatalf("unexpected token hash: %q", tokenHash)
	}
	if prefix == "" || strings.Contains(raw, prefix) == false {
		t.Fatalf("unexpected display prefix: %q for token %q", prefix, raw)
	}
	if got := HashBearerToken(raw); got != tokenHash {
		t.Fatalf("hash mismatch: %q != %q", got, tokenHash)
	}
	if padded := HashBearerToken(raw + " "); padded == tokenHash {
		t.Fatalf("padded bearer token hash matched exact token hash: %q", padded)
	}
	if control := HashBearerToken(raw + "\t"); control == tokenHash {
		t.Fatalf("control-character bearer token hash matched exact token hash: %q", control)
	}
	if got := TokenPrefix(raw + " "); got != "" {
		t.Fatalf("padded bearer token produced display prefix %q, want empty", got)
	}
	if got := TokenPrefix(raw + "\ufffd"); got != "" {
		t.Fatalf("replacement-rune bearer token produced display prefix %q, want empty", got)
	}
}

func TestActorContext(t *testing.T) {
	actor := Actor{ID: "u1", Type: ActorTypeUser, DisplayName: "Admin", Roles: []string{"Platform Admin"}}
	ctx := WithActor(context.Background(), actor)
	got, ok := ActorFromContext(ctx)
	if !ok {
		t.Fatal("expected actor in context")
	}
	if got.ID != actor.ID || got.Type != actor.Type {
		t.Fatalf("unexpected actor: %#v", got)
	}
}
