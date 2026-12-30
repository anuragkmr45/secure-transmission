package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLDAPAuthenticatorBindsEscapedUserDN(t *testing.T) {
	conn := &stubLDAPConnection{}
	authenticator, err := NewLDAPAuthenticator(LDAPConfig{
		URL:            "ldap://ldap.example.test:389",
		UserDNTemplate: "uid=%s,ou=People,dc=example,dc=test",
		StartTLS:       true,
		Timeout:        2 * time.Second,
		Dial: func(context.Context, LDAPConfig) (LDAPConnection, error) {
			return conn, nil
		},
	})
	if err != nil {
		t.Fatalf("NewLDAPAuthenticator() error = %v", err)
	}

	principal, err := authenticator.Authenticate(context.Background(), " Operator.User ", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if principal.Username != "operator.user" || principal.Subject != "uid=operator.user,ou=People,dc=example,dc=test" {
		t.Fatalf("principal = %#v", principal)
	}
	if !conn.startedTLS {
		t.Fatal("ldap:// authentication did not start TLS")
	}
	if conn.bindDN != "uid=operator.user,ou=People,dc=example,dc=test" || conn.bindPassword != "correct horse battery staple" {
		t.Fatalf("bind dn/password = %q/%q", conn.bindDN, conn.bindPassword)
	}
	if !conn.closed {
		t.Fatal("LDAP connection was not closed")
	}
}

func TestLDAPAuthenticatorRejectsUnsafeConfigurationAndNames(t *testing.T) {
	tests := []struct {
		name   string
		config LDAPConfig
	}{
		{name: "ldap without starttls", config: LDAPConfig{URL: "ldap://ldap.example.test", UserDNTemplate: "uid=%s,dc=example,dc=test"}},
		{name: "embedded credentials", config: LDAPConfig{URL: "ldaps://user:pass@ldap.example.test", UserDNTemplate: "uid=%s,dc=example,dc=test"}},
		{name: "missing placeholder", config: LDAPConfig{URL: "ldaps://ldap.example.test", UserDNTemplate: "uid=admin,dc=example,dc=test"}},
		{name: "multiple placeholders", config: LDAPConfig{URL: "ldaps://ldap.example.test", UserDNTemplate: "uid=%s-%s,dc=example,dc=test"}},
		{name: "long timeout", config: LDAPConfig{URL: "ldaps://ldap.example.test", UserDNTemplate: "uid=%s,dc=example,dc=test", Timeout: time.Minute}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewLDAPAuthenticator(tt.config); err == nil {
				t.Fatal("NewLDAPAuthenticator() unexpectedly succeeded")
			}
		})
	}

	authenticator, err := NewLDAPAuthenticator(LDAPConfig{
		URL:            "ldaps://ldap.example.test",
		UserDNTemplate: "uid=%s,dc=example,dc=test",
		Dial: func(context.Context, LDAPConfig) (LDAPConnection, error) {
			t.Fatal("unsafe username should be rejected before dialing LDAP")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewLDAPAuthenticator() error = %v", err)
	}
	for _, username := range []string{"", "admin,dc=example", "admin user", "utilisateur-é"} {
		if _, err := authenticator.Authenticate(context.Background(), username, "password"); !errors.Is(err, ErrInvalidLDAPCredentials) {
			t.Fatalf("Authenticate(%q) error = %v, want invalid credentials", username, err)
		}
	}
}

func TestLDAPAuthenticatorMapsBindFailuresToInvalidCredentials(t *testing.T) {
	authenticator, err := NewLDAPAuthenticator(LDAPConfig{
		URL:            "ldaps://ldap.example.test",
		UserDNTemplate: "uid=%s,dc=example,dc=test",
		Dial: func(context.Context, LDAPConfig) (LDAPConnection, error) {
			return &stubLDAPConnection{bindErr: errors.New("invalid bind")}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewLDAPAuthenticator() error = %v", err)
	}
	_, err = authenticator.Authenticate(context.Background(), "operator", "wrong")
	if !errors.Is(err, ErrInvalidLDAPCredentials) {
		t.Fatalf("Authenticate() error = %v, want invalid credentials", err)
	}
	if !strings.Contains(err.Error(), "LDAP credentials") {
		t.Fatalf("unexpected public error text: %v", err)
	}
}

type stubLDAPConnection struct {
	bindDN       string
	bindPassword string
	bindErr      error
	startTLS     *tls.Config
	startedTLS   bool
	closed       bool
}

func (s *stubLDAPConnection) Bind(username string, password string) error {
	s.bindDN = username
	s.bindPassword = password
	return s.bindErr
}

func (s *stubLDAPConnection) StartTLS(config *tls.Config) error {
	s.startedTLS = true
	s.startTLS = config
	return nil
}

func (s *stubLDAPConnection) Close() error {
	s.closed = true
	return nil
}
