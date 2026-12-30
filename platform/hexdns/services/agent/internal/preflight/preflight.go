package preflight

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/mtls"
	"hexdns.local/agent/internal/writer"
)

type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"

	minimumFreeDiskBytes uint64 = 1 << 30
)

var errManagerRedirect = errors.New("manager redirect rejected")

type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

func RunDefault(managerPort int) []Check {
	checks := []Check{
		OSInfo(),
		TCPPortAvailable(53),
		UDPPortAvailable(53),
		TCPPortAvailable(managerPort),
		DiskSpace(),
		TimeSync(),
	}
	return checks
}

func Run(cfg config.Config) []Check {
	checks := RunDefault(cfg.ManagerPort())
	for index, check := range checks {
		if check.Name == "disk_space" {
			checks[index] = DiskSpaceAt(cfg.StateDir)
			break
		}
	}
	checks = append(checks,
		DataDirWritable(cfg.StateDir),
		ZoneWriterGateway(cfg),
		ManagerReachableWithConfig(cfg),
		BinaryPresent("pdns_server"),
		BinaryPresent("unbound"),
		BinaryPresent("dnsdist"),
		ContainerOrSystemdMode(),
	)
	return checks
}

// ZoneWriterGateway probes the explicitly configured local writer socket
// without reaching PowerDNS or backend mutation/read paths.
func ZoneWriterGateway(cfg config.Config) Check {
	if !cfg.ZoneWriterEnabled {
		return Check{Name: "zone_writer_gateway", Status: StatusWarn, Detail: "disabled; zone RRset delivery will fail closed unless explicitly enabled"}
	}
	authMode, authModeErr := preflightAuthMode(cfg.AuthMode)
	if authModeErr != nil || !cfg.RequireMTLS || authMode != "mtls" {
		return Check{Name: "zone_writer_gateway", Status: StatusFail, Detail: "enabled writer requires requireMTLS=true and authMode=mtls"}
	}
	if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced || !cfg.RequireZoneDeliveryFences {
		return Check{Name: "zone_writer_gateway", Status: StatusFail, Detail: "enabled writer requires signed, expiring desired state and zone delivery fences"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := writer.ProbeUnixSocket(ctx, cfg.ZoneWriterSocketPath, 2*time.Second); err != nil {
		return Check{Name: "zone_writer_gateway", Status: StatusFail, Detail: "gateway probe failed: " + err.Error()}
	}
	return Check{Name: "zone_writer_gateway", Status: StatusPass, Detail: "gateway accepted protocol probe"}
}

func preflightAuthMode(value string) (string, error) {
	switch value {
	case "bearer", "auto", "mtls":
		return value, nil
	default:
		return "", fmt.Errorf("authMode must be bearer, auto, or mtls")
	}
}

func OSInfo() Check {
	hostname, _ := os.Hostname()
	return Check{
		Name:   "os_info",
		Status: StatusPass,
		Detail: fmt.Sprintf("hostname=%s os=%s arch=%s", hostname, runtime.GOOS, runtime.GOARCH),
	}
}

func TCPPortAvailable(port int) Check {
	addr := fmt.Sprintf(":%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return Check{
			Name:   fmt.Sprintf("tcp_%d_available", port),
			Status: StatusFail,
			Detail: err.Error(),
		}
	}
	_ = ln.Close()
	return Check{
		Name:   fmt.Sprintf("tcp_%d_available", port),
		Status: StatusPass,
		Detail: "port can be bound by this process",
	}
}

func UDPPortAvailable(port int) Check {
	addr := fmt.Sprintf(":%d", port)
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return Check{
			Name:   fmt.Sprintf("udp_%d_available", port),
			Status: StatusFail,
			Detail: err.Error(),
		}
	}
	_ = conn.Close()
	return Check{
		Name:   fmt.Sprintf("udp_%d_available", port),
		Status: StatusPass,
		Detail: "port can be bound by this process",
	}
}

func DiskSpace() Check {
	return DiskSpaceAt(".")
}

// DiskSpaceAt measures the filesystem that contains the Agent's persisted
// state. A deployment may place StateDir on a separate volume from the
// process working directory, so checking "." can report a misleading pass.
func DiskSpaceAt(path string) Check {
	probePath, err := existingFilesystemPath(path)
	if err != nil {
		return Check{
			Name:   "disk_space",
			Status: StatusWarn,
			Detail: "disk capacity is unavailable",
		}
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(probePath, &stat); err == nil {
		free := stat.Bavail * uint64(stat.Bsize)
		return diskSpaceCheck(free)
	}
	return Check{
		Name:   "disk_space",
		Status: StatusWarn,
		Detail: "disk capacity is unavailable",
	}
}

// existingFilesystemPath resolves a not-yet-created StateDir to its nearest
// existing ancestor so preflight measures the correct volume before the first
// enrollment creates the directory. Existing symlinks are rejected rather
// than followed; DataDirWritable remains the authoritative directory check.
func existingFilesystemPath(path string) (string, error) {
	current := filepath.Clean(path)
	for {
		info, err := os.Lstat(current)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("disk probe path must not contain symlink path components")
			}
			return current, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return current, nil
		}
		current = parent
	}
}

func diskSpaceCheck(freeBytes uint64) Check {
	if freeBytes < minimumFreeDiskBytes {
		return Check{
			Name:   "disk_space",
			Status: StatusFail,
			Detail: fmt.Sprintf("free_bytes=%d below minimum_free_bytes=%d", freeBytes, minimumFreeDiskBytes),
		}
	}
	return Check{
		Name:   "disk_space",
		Status: StatusPass,
		Detail: fmt.Sprintf("free_bytes=%d", freeBytes),
	}
}

func DataDirWritable(path string) Check {
	if err := validateDirectoryAncestors(path); err != nil {
		return Check{Name: "data_dir_writable", Status: StatusFail, Detail: err.Error()}
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return Check{Name: "data_dir_writable", Status: StatusFail, Detail: err.Error()}
	}
	if err := validateDirectoryAncestors(path); err != nil {
		return Check{Name: "data_dir_writable", Status: StatusFail, Detail: err.Error()}
	}
	f, err := os.CreateTemp(path, ".preflight-*")
	if err != nil {
		return Check{Name: "data_dir_writable", Status: StatusFail, Detail: err.Error()}
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return Check{Name: "data_dir_writable", Status: StatusPass, Detail: path}
}

// validateDirectoryAncestors ensures the preflight probe cannot write through
// a symlink, non-directory, or unsafe configured state directory. The state
// writer applies the same fail-closed boundary; keeping the probe aligned
// prevents a misleading pass.
func validateDirectoryAncestors(path string) error {
	clean := filepath.Clean(path)
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect data directory: %w", err)
		}
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("data directory must not contain symlink path components")
			}
			if !info.IsDir() {
				return fmt.Errorf("data directory path component is not a directory")
			}
			if current == clean && info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("data directory must not be group/world writable")
			}
			if current == clean && !ownedByCurrentUser(info) {
				return fmt.Errorf("data directory must be owned by the agent user")
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func ManagerReachable(managerURL string) Check {
	return managerReachable(managerURL, nil)
}

// ManagerReachableWithConfig probes the Manager through the same trust
// material that the Agent uses for its operational client. A plain
// http.Client would silently fall back to system roots and omit a configured
// client certificate, making preflight report a misleading network result for
// an otherwise unusable mTLS deployment.
func ManagerReachableWithConfig(cfg config.Config) Check {
	tlsConfig, err := managerTLSConfig(cfg)
	if err != nil {
		return Check{Name: "manager_reachable", Status: StatusFail, Detail: "load Manager TLS material: " + err.Error()}
	}
	return managerReachable(cfg.ManagerURL, tlsConfig)
}

func managerReachable(managerURL string, tlsConfig *tls.Config) Check {
	healthURL, err := managerHealthURL(managerURL)
	if err != nil {
		return Check{Name: "manager_reachable", Status: StatusFail, Detail: err.Error()}
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		transport = &http.Transport{}
	} else {
		transport = transport.Clone()
	}
	transport.TLSClientConfig = tlsConfig
	defer transport.CloseIdleConnections()
	client := http.Client{
		Timeout:   2 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errManagerRedirect
		},
	}
	resp, err := client.Get(healthURL)
	if err != nil {
		if errors.Is(err, errManagerRedirect) {
			return Check{Name: "manager_reachable", Status: StatusWarn, Detail: errManagerRedirect.Error()}
		}
		return Check{Name: "manager_reachable", Status: StatusWarn, Detail: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return Check{Name: "manager_reachable", Status: StatusPass, Detail: managerURL}
	}
	return Check{Name: "manager_reachable", Status: StatusWarn, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}
}

func managerHealthURL(managerURL string) (string, error) {
	trimmed := strings.TrimSpace(managerURL)
	if trimmed == "" || trimmed != managerURL {
		return "", fmt.Errorf("managerUrl must be an absolute trimmed http or https URL")
	}
	if !utf8.ValidString(trimmed) || strings.ContainsRune(trimmed, utf8.RuneError) || strings.ContainsFunc(trimmed, unicode.IsControl) {
		return "", fmt.Errorf("managerUrl is invalid")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("managerUrl must be an absolute http or https URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("managerUrl must not include userinfo, query, or fragment")
	}
	if escapedPath := parsed.EscapedPath(); escapedPath != "" && escapedPath != "/" {
		return "", fmt.Errorf("managerUrl must not include a path")
	}
	if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", fmt.Errorf("managerUrl host is unsafe")
		}
	}
	parsed.Path = "/healthz"
	parsed.RawPath = ""
	return parsed.String(), nil
}

func managerTLSConfig(cfg config.Config) (*tls.Config, error) {
	authMode, err := preflightAuthMode(cfg.AuthMode)
	if err != nil {
		return nil, err
	}
	paths := mtls.ConfigPaths{}
	if strings.TrimSpace(cfg.CACertPath) != "" || strings.TrimSpace(cfg.ClientCertPath) != "" || strings.TrimSpace(cfg.ClientKeyPath) != "" {
		paths.CAFile = cfg.CACertPath
		paths.CertFile = cfg.ClientCertPath
		paths.KeyFile = cfg.ClientKeyPath
	} else if cfg.RequireMTLS || authMode == "mtls" {
		paths = mtls.DefaultCertPaths(cfg.StateDir)
	} else if authMode == "auto" && strings.HasPrefix(cfg.ManagerURL, "https://") {
		// Auto mode may discover a previously enrolled generation under the
		// Agent state directory. Only opt into those paths when material exists;
		// otherwise preserve the documented HTTPS-with-system-roots fallback.
		candidate := mtls.DefaultCertPaths(cfg.StateDir)
		for _, path := range []string{candidate.CAFile, candidate.CertFile, candidate.KeyFile, candidate.BundleFile, candidate.BundlePointerFile} {
			if _, err := os.Stat(path); err == nil {
				paths = candidate
				break
			}
		}
	}
	if cfg.RequireMTLS || authMode == "mtls" {
		return mtls.ClientTLSConfigRequired(paths)
	}
	return mtls.ClientTLSConfig(paths)
}

func BinaryPresent(name string) Check {
	if path, err := exec.LookPath(name); err == nil {
		return Check{Name: "binary_" + name, Status: StatusPass, Detail: path}
	}
	return Check{Name: "binary_" + name, Status: StatusWarn, Detail: "binary not found in PATH"}
}

func ContainerOrSystemdMode() Check {
	container := strings.TrimSpace(os.Getenv("container")) != "" || strings.TrimSpace(os.Getenv("CONTAINER")) != ""
	if !container {
		for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
			if _, err := os.Stat(marker); err == nil {
				container = true
				break
			}
		}
	}

	pidOne := ""
	if data, err := os.ReadFile("/proc/1/comm"); err == nil {
		pidOne = strings.TrimSpace(string(data))
	}
	_, systemdPathErr := exec.LookPath("systemctl")
	return runtimeModeCheck(container, pidOne, systemdPathErr == nil)
}

func runtimeModeCheck(container bool, pidOne string, systemdAvailable bool) Check {
	if container {
		return Check{Name: "runtime_mode", Status: StatusPass, Detail: "container runtime detected"}
	}
	if pidOne == "systemd" {
		return Check{Name: "runtime_mode", Status: StatusPass, Detail: "systemd is PID 1"}
	}
	if systemdAvailable {
		if pidOne == "" {
			return Check{Name: "runtime_mode", Status: StatusWarn, Detail: "systemctl is available but PID 1 could not be identified; service activation is unproven"}
		}
		return Check{Name: "runtime_mode", Status: StatusWarn, Detail: fmt.Sprintf("systemctl is available but PID 1 is %s; service activation is unproven", pidOne)}
	}
	return Check{Name: "runtime_mode", Status: StatusWarn, Detail: "container and systemd runtime were not detected; service activation is unproven"}
}

func TimeSync() Check {
	if timedatectl, err := exec.LookPath("timedatectl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		output, commandErr := exec.CommandContext(ctx, timedatectl, "show", "--property=NTPSynchronized", "--value").CombinedOutput()
		if ctx.Err() == context.DeadlineExceeded {
			return Check{Name: "time_sync", Status: StatusWarn, Detail: "timedatectl synchronization check timed out"}
		}
		return timeSyncCheck("timedatectl", strings.TrimSpace(string(output)), commandErr)
	}
	if chronyc, err := exec.LookPath("chronyc"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		output, commandErr := exec.CommandContext(ctx, chronyc, "tracking").CombinedOutput()
		if ctx.Err() == context.DeadlineExceeded {
			return Check{Name: "time_sync", Status: StatusWarn, Detail: "chronyc synchronization check timed out"}
		}
		return chronyTimeSyncCheck(strings.TrimSpace(string(output)), commandErr)
	}
	return Check{Name: "time_sync", Status: StatusWarn, Detail: "timedatectl and chronyc were not found; time synchronization is unproven"}
}

func timeSyncCheck(source string, output string, commandErr error) Check {
	if commandErr == nil {
		switch strings.ToLower(strings.TrimSpace(output)) {
		case "yes", "true", "1":
			return Check{Name: "time_sync", Status: StatusPass, Detail: source + " reports synchronized"}
		case "no", "false", "0":
			return Check{Name: "time_sync", Status: StatusWarn, Detail: source + " reports unsynchronized"}
		}
	}
	return Check{Name: "time_sync", Status: StatusWarn, Detail: source + " synchronization status is unavailable"}
}

func chronyTimeSyncCheck(output string, commandErr error) Check {
	if commandErr == nil {
		for _, line := range strings.Split(output, "\n") {
			lowerLine := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(lowerLine, "leap status") && strings.Contains(lowerLine, "normal") {
				return Check{Name: "time_sync", Status: StatusPass, Detail: "chronyc reports synchronized"}
			}
		}
		if strings.Contains(strings.ToLower(output), "not synchronised") || strings.Contains(strings.ToLower(output), "not synchronized") {
			return Check{Name: "time_sync", Status: StatusWarn, Detail: "chronyc reports unsynchronized"}
		}
	}
	return Check{Name: "time_sync", Status: StatusWarn, Detail: "chronyc synchronization status is unavailable"}
}
