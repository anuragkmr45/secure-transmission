package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/agent/internal/writer"
)

const (
	maxPowerDNSAPIKeyFileBytes = 4096
	maxZoneWriterSocketPath    = 104
	defaultFenceStatePath      = "/var/lib/hexdns-zone-writer/fence-state.json"
	inlineAPIKeyOverrideEnv    = "HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY"
)

type config struct {
	socketPath     string
	fenceStatePath string
	backend        writer.PowerDNSBackendConfig
	timeout        time.Duration
}

var buildVersion = "development"

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
			if err := runHealthcheck(); err != nil {
				log.Printf("zone-writer healthcheck failed: %v", err)
				os.Exit(1)
			}
			return
		}
		log.Printf("zone-writer argument rejected")
		os.Exit(2)
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Printf("zone-writer configuration rejected: %v", err)
		os.Exit(2)
	}
	backend, err := writer.NewPowerDNSBackend(cfg.backend)
	if err != nil {
		log.Printf("zone-writer PowerDNS backend rejected: %v", err)
		os.Exit(2)
	}
	fenceStore, err := writer.NewDurableFenceStore(cfg.fenceStatePath)
	if err != nil {
		log.Printf("zone-writer fence state rejected: %v", err)
		os.Exit(2)
	}
	listener, err := writer.ListenUnixSocket(cfg.socketPath)
	if err != nil {
		log.Printf("zone-writer socket rejected: %v", err)
		os.Exit(2)
	}
	defer func() {
		_ = listener.Close()
		_ = writer.RemoveUnixSocket(cfg.socketPath)
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server := &writer.UnixSocketServer{Backend: backend, Fence: fenceStore, Timeout: cfg.timeout}
	if err := server.Serve(ctx, listener); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("zone-writer stopped: %v", err)
		os.Exit(1)
	}
}

func runHealthcheck() error {
	rawSocketPath := os.Getenv("HEXDNS_ZONE_WRITER_SOCKET_PATH")
	if !validConfiguredSocketPath(rawSocketPath) {
		return errors.New("zone-writer socket path must be an absolute bounded path")
	}
	timeout, err := configuredTimeout()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return writer.ProbeUnixSocket(ctx, rawSocketPath, timeout)
}

func loadConfig() (config, error) {
	rawSocketPath := os.Getenv("HEXDNS_ZONE_WRITER_SOCKET_PATH")
	socketPath := strings.TrimSpace(rawSocketPath)
	rawAPIURL := os.Getenv("HEXDNS_POWERDNS_API_URL")
	apiURL := strings.TrimSpace(rawAPIURL)
	allowHTTP, err := strictOptionalBoolEnv("HEXDNS_ZONE_WRITER_ALLOW_HTTP")
	if err != nil {
		return config{}, err
	}
	authorityMarker, err := strictDefaultTrueBoolEnv("HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER")
	if err != nil {
		return config{}, err
	}
	requireAuthorityMetadata, err := strictOptionalBoolEnv("HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA")
	if err != nil {
		return config{}, err
	}
	if requireAuthorityMetadata && !authorityMarker {
		return config{}, errors.New("PowerDNS authority metadata requirement needs HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true")
	}
	if socketPath == "" || apiURL == "" {
		return config{}, errors.New("socket path and PowerDNS API URL are required")
	}
	if rawAPIURL != apiURL {
		return config{}, errors.New("PowerDNS API URL must not include surrounding whitespace")
	}
	if !validConfiguredSocketPath(rawSocketPath) {
		return config{}, errors.New("zone-writer socket path must be an absolute bounded path")
	}
	if err := validateConfiguredPowerDNSAPIURL(apiURL, allowHTTP); err != nil {
		return config{}, err
	}
	apiKey, err := powerDNSAPIKeyFromEnvironment()
	if err != nil {
		return config{}, err
	}
	rawFenceStatePath := os.Getenv("HEXDNS_ZONE_WRITER_FENCE_STATE_PATH")
	fenceStatePath := rawFenceStatePath
	if rawFenceStatePath == "" {
		fenceStatePath = defaultFenceStatePath
	}
	if !validConfiguredFenceStatePath(fenceStatePath) {
		return config{}, errors.New("zone-writer fence state path must be an absolute file path below an explicit state directory")
	}
	timeout, err := configuredTimeout()
	if err != nil {
		return config{}, err
	}
	caFile, err := optionalConfiguredFilePath("HEXDNS_POWERDNS_CA_FILE")
	if err != nil {
		return config{}, err
	}
	clientCertFile, err := optionalConfiguredFilePath("HEXDNS_POWERDNS_CLIENT_CERT_FILE")
	if err != nil {
		return config{}, err
	}
	clientKeyFile, err := optionalConfiguredFilePath("HEXDNS_POWERDNS_CLIENT_KEY_FILE")
	if err != nil {
		return config{}, err
	}
	tlsServerName, err := writer.NormalizePowerDNSTLSServerName(os.Getenv("HEXDNS_POWERDNS_TLS_SERVER_NAME"))
	if err != nil {
		return config{}, err
	}
	serverID, err := writer.NormalizePowerDNSServerID(os.Getenv("HEXDNS_POWERDNS_SERVER_ID"))
	if err != nil {
		return config{}, err
	}
	return config{
		socketPath:     socketPath,
		fenceStatePath: fenceStatePath,
		timeout:        timeout,
		backend: writer.PowerDNSBackendConfig{
			APIURL:                   apiURL,
			APIKey:                   apiKey,
			AllowHTTP:                allowHTTP,
			ServerID:                 serverID,
			Timeout:                  timeout,
			CAFile:                   caFile,
			ClientCertFile:           clientCertFile,
			ClientKeyFile:            clientKeyFile,
			TLSServerName:            tlsServerName,
			AuthorityMarker:          authorityMarker,
			RequireAuthorityMetadata: requireAuthorityMetadata,
		},
	}, nil
}

func configuredTimeout() (time.Duration, error) {
	timeout := 5 * time.Second
	if rawValue := os.Getenv("HEXDNS_ZONE_WRITER_TIMEOUT"); rawValue != "" {
		raw := strings.TrimSpace(rawValue)
		if raw == "" || raw != rawValue {
			return 0, errors.New("HEXDNS_ZONE_WRITER_TIMEOUT must not include surrounding whitespace")
		}
		if strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-") {
			return 0, errors.New("HEXDNS_ZONE_WRITER_TIMEOUT must be between 1ns and 60s")
		}
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 || parsed > 60*time.Second {
			return 0, errors.New("HEXDNS_ZONE_WRITER_TIMEOUT must be between 1ns and 60s")
		}
		timeout = parsed
	}
	return timeout, nil
}

func validateConfiguredPowerDNSAPIURL(apiURL string, allowHTTP bool) error {
	if apiURL == "" || !utf8.ValidString(apiURL) || strings.ContainsRune(apiURL, utf8.RuneError) || strings.ContainsFunc(apiURL, unicode.IsControl) {
		return errors.New("PowerDNS API URL is invalid")
	}
	parsed, err := url.Parse(strings.TrimRight(apiURL, "/"))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("PowerDNS API URL must use http or https and include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("PowerDNS API URL must not include userinfo, query, or fragment")
	}
	if err := validatePowerDNSAPIURLHost(parsed.Hostname()); err != nil {
		return err
	}
	if parsed.Scheme == "http" && !allowHTTP {
		return errors.New("PowerDNS writer requires HTTPS unless HEXDNS_ZONE_WRITER_ALLOW_HTTP=true")
	}
	return nil
}

func validatePowerDNSAPIURLHost(host string) error {
	if host == "" {
		return errors.New("PowerDNS API URL must include a host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return errors.New("PowerDNS API URL host is unsafe")
		}
	}
	return nil
}

func powerDNSAPIKeyFromEnvironment() (string, error) {
	allowInlineKey, err := strictOptionalBoolEnv(inlineAPIKeyOverrideEnv)
	if err != nil {
		return "", err
	}
	rawInlineKey := os.Getenv("HEXDNS_POWERDNS_API_KEY")
	inlineKey := strings.TrimSpace(rawInlineKey)
	rawKeyFile := os.Getenv("HEXDNS_POWERDNS_API_KEY_FILE")
	keyFile := strings.TrimSpace(rawKeyFile)
	if rawInlineKey != "" && (inlineKey == "" || rawInlineKey != inlineKey || !validPowerDNSAPIKey(inlineKey)) {
		return "", errors.New("PowerDNS inline API key is invalid")
	}
	if rawKeyFile != "" && (keyFile == "" || rawKeyFile != keyFile) {
		return "", errors.New("PowerDNS API key file path is invalid")
	}
	if inlineKey != "" && keyFile != "" {
		return "", errors.New("configure either HEXDNS_POWERDNS_API_KEY or HEXDNS_POWERDNS_API_KEY_FILE, not both")
	}
	if inlineKey != "" {
		if !allowInlineKey {
			return "", errors.New("PowerDNS inline credential requires explicit lab override")
		}
		return inlineKey, nil
	}
	if keyFile == "" {
		return "", errors.New("PowerDNS API key or private key file is required")
	}
	return readPowerDNSAPIKeyFile(rawKeyFile)
}

func strictOptionalBoolEnv(name string) (bool, error) {
	switch os.Getenv(name) {
	case "":
		return false, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be exactly true or false when set", name)
	}
}

func strictDefaultTrueBoolEnv(name string) (bool, error) {
	switch os.Getenv(name) {
	case "":
		return true, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be exactly true or false when set", name)
	}
}

func readPowerDNSAPIKeyFile(path string) (string, error) {
	if !validConfiguredFilePath(path) {
		return "", errors.New("PowerDNS API key file is unavailable")
	}
	if filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Dir(path) == string(filepath.Separator) {
		return "", errors.New("PowerDNS API key file path must be canonical")
	}
	if err := validatePowerDNSAPIKeyFilePath(path); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPowerDNSAPIKeyFileBytes || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("PowerDNS API key file is unavailable")
	}
	if !ownedByCurrentUser(info) {
		return "", errors.New("PowerDNS API key file must be owned by the writer user")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", errors.New("PowerDNS API key file is unavailable")
	}
	file := os.NewFile(uintptr(fd), "powerdns-api-key")
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() <= 0 || stat.Size() > maxPowerDNSAPIKeyFileBytes || stat.Mode().Perm()&0o077 != 0 {
		return "", errors.New("PowerDNS API key file is unavailable")
	}
	if !ownedByCurrentUser(stat) {
		return "", errors.New("PowerDNS API key file must be owned by the writer user")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPowerDNSAPIKeyFileBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxPowerDNSAPIKeyFileBytes {
		return "", errors.New("PowerDNS API key file is unavailable")
	}
	key := string(data)
	if strings.HasSuffix(key, "\n") {
		key = strings.TrimSuffix(key, "\n")
	}
	if key == "" || key != strings.TrimSpace(key) || !validPowerDNSAPIKey(key) {
		return "", fmt.Errorf("PowerDNS API key file is invalid")
	}
	return key, nil
}

func validPowerDNSAPIKey(key string) bool {
	return len(key) <= maxPowerDNSAPIKeyFileBytes && utf8.ValidString(key) && !strings.ContainsRune(key, utf8.RuneError) && !strings.ContainsFunc(key, unicode.IsControl)
}

func validatePowerDNSAPIKeyFilePath(path string) error {
	keyParent := filepath.Dir(filepath.Clean(path))
	current := keyParent
	for {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("PowerDNS API key file is unavailable")
		}
		if current == keyParent && info.Mode().Perm()&0o022 != 0 {
			return errors.New("PowerDNS API key file parent must not be group/world writable")
		}
		if current != keyParent && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("PowerDNS API key file ancestor must not be group/world writable unless sticky")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func validConfiguredSocketPath(path string) bool {
	if path == "" || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || strings.TrimSpace(path) != path || !filepath.IsAbs(path) || len(path) > maxZoneWriterSocketPath {
		return false
	}
	cleaned := filepath.Clean(path)
	return cleaned == path && filepath.Base(cleaned) != "." && filepath.Dir(cleaned) != string(filepath.Separator)
}

func validConfiguredFilePath(path string) bool {
	return path != "" && utf8.ValidString(path) && !strings.ContainsRune(path, utf8.RuneError) && !strings.ContainsFunc(path, unicode.IsControl) && strings.TrimSpace(path) == path && filepath.IsAbs(path)
}

func validConfiguredFenceStatePath(path string) bool {
	if !validConfiguredFilePath(path) {
		return false
	}
	cleaned := filepath.Clean(path)
	return cleaned == path && filepath.Base(cleaned) != "." && filepath.Dir(cleaned) != string(filepath.Separator)
}

func optionalConfiguredFilePath(name string) (string, error) {
	path := os.Getenv(name)
	if path == "" {
		return "", nil
	}
	if !validConfiguredFilePath(path) {
		return "", fmt.Errorf("%s must be an absolute path", name)
	}
	if filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Dir(path) == string(filepath.Separator) {
		return "", fmt.Errorf("%s must be a canonical absolute file path below an explicit directory", name)
	}
	return path, nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}
