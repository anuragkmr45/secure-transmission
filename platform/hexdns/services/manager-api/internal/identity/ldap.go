package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ldap "github.com/go-ldap/ldap/v3"
)

const (
	defaultLDAPTimeout = 5 * time.Second
	maxLDAPURLBytes    = 512
	maxLDAPDNBytes     = 512
)

var ErrInvalidLDAPCredentials = errors.New("LDAP credentials are invalid")

type LDAPConfig struct {
	URL            string
	UserDNTemplate string
	StartTLS       bool
	Timeout        time.Duration
	TLSConfig      *tls.Config
	Dial           LDAPDialFunc
}

type LDAPDialFunc func(context.Context, LDAPConfig) (LDAPConnection, error)

type LDAPConnection interface {
	Bind(string, string) error
	StartTLS(*tls.Config) error
	Close() error
}

type LDAPAuthenticator struct {
	url            string
	userDNTemplate string
	startTLS       bool
	timeout        time.Duration
	tlsConfig      *tls.Config
	dial           LDAPDialFunc
}

func NewLDAPAuthenticator(cfg LDAPConfig) (*LDAPAuthenticator, error) {
	endpoint, err := validateLDAPURL(cfg.URL, cfg.StartTLS)
	if err != nil {
		return nil, err
	}
	template := strings.TrimSpace(cfg.UserDNTemplate)
	if !validLDAPUserDNTemplate(template) {
		return nil, errors.New("LDAP user DN template is invalid")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLDAPTimeout
	}
	if timeout < time.Second || timeout > 30*time.Second {
		return nil, errors.New("LDAP timeout must be between 1s and 30s")
	}
	tlsConfig := cfg.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsConfig = tlsConfig.Clone()
		if tlsConfig.MinVersion == 0 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	dial := cfg.Dial
	if dial == nil {
		dial = dialLDAP
	}
	return &LDAPAuthenticator{
		url:            endpoint,
		userDNTemplate: template,
		startTLS:       cfg.StartTLS,
		timeout:        timeout,
		tlsConfig:      tlsConfig,
		dial:           dial,
	}, nil
}

func (a *LDAPAuthenticator) Authenticate(ctx context.Context, username string, password string) (Principal, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !validLDAPLoginName(username) || password == "" {
		return Principal{}, ErrInvalidLDAPCredentials
	}
	dn := fmt.Sprintf(a.userDNTemplate, ldap.EscapeDN(username))
	conn, err := a.dial(ctx, LDAPConfig{URL: a.url, StartTLS: a.startTLS, Timeout: a.timeout, TLSConfig: a.tlsConfig})
	if err != nil {
		return Principal{}, ErrInvalidLDAPCredentials
	}
	defer func() { _ = conn.Close() }()
	if a.startTLS {
		if err := conn.StartTLS(a.tlsConfig); err != nil {
			return Principal{}, ErrInvalidLDAPCredentials
		}
	}
	if err := conn.Bind(dn, password); err != nil {
		return Principal{}, ErrInvalidLDAPCredentials
	}
	return Principal{Issuer: a.url, Subject: dn, Username: username, AuthenticatedAt: time.Now().UTC()}, nil
}

func (a *LDAPAuthenticator) ConfiguredURL() string {
	return a.url
}

func dialLDAP(ctx context.Context, cfg LDAPConfig) (LDAPConnection, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLDAPTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
			dialer.Timeout = remaining
		}
	}
	options := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if !cfg.StartTLS {
		tlsConfig := cfg.TLSConfig
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		options = append(options, ldap.DialWithTLSConfig(tlsConfig))
	}
	conn, err := ldap.DialURL(cfg.URL, options...)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func validateLDAPURL(value string, startTLS bool) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxLDAPURLBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return "", errors.New("LDAP URL is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return "", errors.New("LDAP URL is invalid")
	}
	switch parsed.Scheme {
	case "ldaps":
		return parsed.String(), nil
	case "ldap":
		if !startTLS {
			return "", errors.New("LDAP URL requires ldaps:// or StartTLS")
		}
		return parsed.String(), nil
	default:
		return "", errors.New("LDAP URL must use ldap:// or ldaps://")
	}
}

func validLDAPUserDNTemplate(value string) bool {
	if value == "" || len(value) > maxLDAPDNBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	if strings.Count(value, "%s") != 1 || strings.Contains(value, "%v") || strings.Contains(value, "%q") {
		return false
	}
	return true
}

func validLDAPLoginName(value string) bool {
	if value == "" || len(value) > 254 || value != strings.TrimSpace(value) || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' {
			continue
		}
		if character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '.', '_', '-', '@':
			continue
		default:
			return false
		}
	}
	return true
}
