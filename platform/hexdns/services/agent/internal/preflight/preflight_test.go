package preflight

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/writer"
)

func TestRuntimeModeCheckDetectsContainer(t *testing.T) {
	check := runtimeModeCheck(true, "", false)
	if check.Status != StatusPass || check.Detail != "container runtime detected" {
		t.Fatalf("container runtime check = %#v", check)
	}
}

func TestRuntimeModeCheckDetectsSystemdPIDOne(t *testing.T) {
	check := runtimeModeCheck(false, "systemd", true)
	if check.Status != StatusPass || check.Detail != "systemd is PID 1" {
		t.Fatalf("systemd runtime check = %#v", check)
	}
}

func TestRuntimeModeCheckWarnsWhenSystemdIsNotPIDOne(t *testing.T) {
	check := runtimeModeCheck(false, "launchd", true)
	if check.Status != StatusWarn || check.Detail != "systemctl is available but PID 1 is launchd; service activation is unproven" {
		t.Fatalf("non-systemd runtime check = %#v", check)
	}
}

func TestRuntimeModeCheckWarnsWhenRuntimeIsUnknown(t *testing.T) {
	check := runtimeModeCheck(false, "", false)
	if check.Status != StatusWarn || check.Detail != "container and systemd runtime were not detected; service activation is unproven" {
		t.Fatalf("unknown runtime check = %#v", check)
	}
}

func TestTimeSyncCheckReportsSynchronized(t *testing.T) {
	check := timeSyncCheck("timedatectl", "yes", nil)
	if check.Status != StatusPass || check.Detail != "timedatectl reports synchronized" {
		t.Fatalf("synchronized time check = %#v", check)
	}
}

func TestTimeSyncCheckReportsUnsynchronized(t *testing.T) {
	check := timeSyncCheck("timedatectl", "no", nil)
	if check.Status != StatusWarn || check.Detail != "timedatectl reports unsynchronized" {
		t.Fatalf("unsynchronized time check = %#v", check)
	}
}

func TestTimeSyncCheckDoesNotExposeCommandOutput(t *testing.T) {
	check := timeSyncCheck("timedatectl", "secret-internal-output", errors.New("command failed"))
	if check.Status != StatusWarn || check.Detail != "timedatectl synchronization status is unavailable" {
		t.Fatalf("unavailable time check = %#v", check)
	}
}

func TestChronyTimeSyncCheckReportsNormalWithAlignedSpacing(t *testing.T) {
	output := "Reference ID    : 192.0.2.1\nLeap status     : Normal\n"
	check := chronyTimeSyncCheck(output, nil)
	if check.Status != StatusPass || check.Detail != "chronyc reports synchronized" {
		t.Fatalf("chrony synchronized check = %#v", check)
	}
}

func TestChronyTimeSyncCheckReportsUnsynchronized(t *testing.T) {
	check := chronyTimeSyncCheck("506 Cannot talk to daemon\n", nil)
	if check.Status != StatusWarn || check.Detail != "chronyc synchronization status is unavailable" {
		t.Fatalf("chrony unavailable check = %#v", check)
	}
	check = chronyTimeSyncCheck("Leap status     : Not synchronised\n", nil)
	if check.Status != StatusWarn || check.Detail != "chronyc reports unsynchronized" {
		t.Fatalf("chrony unsynchronized check = %#v", check)
	}
}

func TestDiskSpaceCheckFailsBelowMinimum(t *testing.T) {
	check := diskSpaceCheck(minimumFreeDiskBytes - 1)
	if check.Status != StatusFail || check.Detail != "free_bytes=1073741823 below minimum_free_bytes=1073741824" {
		t.Fatalf("low disk check = %#v, want fail-closed threshold result", check)
	}
}

func TestDiskSpaceCheckPassesAtMinimum(t *testing.T) {
	check := diskSpaceCheck(minimumFreeDiskBytes)
	if check.Status != StatusPass || check.Detail != "free_bytes=1073741824" {
		t.Fatalf("minimum disk check = %#v, want pass", check)
	}
}

func TestDiskSpaceAtUsesConfiguredPath(t *testing.T) {
	path := t.TempDir()
	check := DiskSpaceAt(path)
	if check.Name != "disk_space" || check.Status == StatusFail {
		t.Fatalf("configured state filesystem check = %#v, want an available filesystem result", check)
	}
}

func TestDiskSpaceAtFallsBackToExistingStateVolume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "state")
	check := DiskSpaceAt(path)
	if check.Status == StatusWarn && check.Detail == "disk capacity is unavailable" {
		t.Fatalf("missing state path did not probe its existing filesystem ancestor: %#v", check)
	}
}

func TestDiskSpaceAtRejectsSymlinkPath(t *testing.T) {
	parent := t.TempDir()
	target := t.TempDir()
	link := filepath.Join(parent, "state")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create state-directory symlink: %v", err)
	}
	check := DiskSpaceAt(filepath.Join(link, "nested"))
	if check.Status != StatusWarn || check.Detail != "disk capacity is unavailable" {
		t.Fatalf("symlinked configured state filesystem check = %#v, want warning", check)
	}
}

func TestDataDirWritableRejectsSymlinkedPath(t *testing.T) {
	realDir := t.TempDir()
	parent := t.TempDir()
	link := filepath.Join(parent, "state")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatalf("create state-directory symlink: %v", err)
	}

	check := DataDirWritable(link)
	if check.Status != StatusFail {
		t.Fatalf("symlinked data directory check = %#v, want fail", check)
	}
	entries, err := os.ReadDir(realDir)
	if err != nil {
		t.Fatalf("read real data directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("preflight probe wrote %d entries through symlinked data directory", len(entries))
	}
}

func TestDataDirWritableRejectsWritableDataDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("create data directory: %v", err)
	}
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatalf("make data directory writable: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0o700)
	})
	check := DataDirWritable(path)
	if check.Status != StatusFail || !strings.Contains(check.Detail, "group/world writable") {
		t.Fatalf("writable data directory check = %#v, want fail-closed mode result", check)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatalf("read data directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("preflight probe wrote %d entries into unsafe data directory", len(entries))
	}
}

func TestDataDirWritableCreatesAndCleansProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state")
	check := DataDirWritable(path)
	if check.Status != StatusPass {
		t.Fatalf("data directory check = %#v, want pass", check)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatalf("read data directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("preflight probe left %d temporary entries", len(entries))
	}
}

func TestZoneWriterGatewayCheckReportsDisabled(t *testing.T) {
	cfg := config.Default()
	check := ZoneWriterGateway(cfg)
	if check.Name != "zone_writer_gateway" || check.Status != StatusWarn || check.Detail != "disabled; zone RRset delivery will fail closed unless explicitly enabled" {
		t.Fatalf("disabled zone writer check = %#v", check)
	}
}

func TestZoneWriterGatewayCheckFailsWhenEnabledSocketUnavailable(t *testing.T) {
	cfg := config.Default()
	cfg.ZoneWriterEnabled = true
	cfg.ZoneWriterSocketPath = filepath.Join(t.TempDir(), "missing.sock")
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.RequireZoneDeliveryFences = true

	check := ZoneWriterGateway(cfg)
	if check.Status != StatusFail || !strings.Contains(check.Detail, "gateway probe failed") {
		t.Fatalf("missing zone writer check = %#v, want fail with probe context", check)
	}
}

func TestZoneWriterGatewayCheckRequiresFencedTrustPolicy(t *testing.T) {
	cfg := config.Default()
	cfg.ZoneWriterEnabled = true
	cfg.ZoneWriterSocketPath = filepath.Join(t.TempDir(), "writer.sock")

	check := ZoneWriterGateway(cfg)
	if check.Status != StatusFail || !strings.Contains(check.Detail, "requires requireMTLS=true and authMode=mtls") {
		t.Fatalf("weak-mtls zone writer check = %#v, want fail with mtls context", check)
	}

	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	check = ZoneWriterGateway(cfg)
	if check.Status != StatusFail || !strings.Contains(check.Detail, "requires signed, expiring desired state and zone delivery fences") {
		t.Fatalf("weak-trust zone writer check = %#v, want fail with trust-policy context", check)
	}
}

func TestZoneWriterGatewayCheckRejectsNonExactAuthMode(t *testing.T) {
	for _, authMode := range []string{" mtls ", "MTLS"} {
		t.Run(authMode, func(t *testing.T) {
			cfg := config.Default()
			cfg.ZoneWriterEnabled = true
			cfg.ZoneWriterSocketPath = filepath.Join(t.TempDir(), "missing.sock")
			cfg.AuthMode = authMode
			cfg.RequireMTLS = true
			cfg.VerifyDesiredStateSignature = true
			cfg.DesiredStateExpiryEnforced = true
			cfg.RequireZoneDeliveryFences = true

			check := ZoneWriterGateway(cfg)
			if check.Status != StatusFail || !strings.Contains(check.Detail, "requires requireMTLS=true and authMode=mtls") {
				t.Fatalf("non-exact auth mode zone writer check = %#v, want fail-closed auth-mode result", check)
			}
		})
	}
}

func TestZoneWriterGatewayCheckUsesProtocolProbeOnly(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "writer.sock")
	listener, err := writer.ListenUnixSocket(socketPath)
	if err != nil {
		t.Fatalf("listen writer socket: %v", err)
	}
	defer listener.Close()

	probed := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			probed <- acceptErr
			return
		}
		defer conn.Close()
		var request map[string]any
		if err := json.NewDecoder(conn).Decode(&request); err != nil {
			probed <- err
			return
		}
		if request["operation"] != "probe" {
			probed <- errors.New("preflight did not send a probe operation")
			return
		}
		probed <- json.NewEncoder(conn).Encode(map[string]any{"error": "zone-writer gateway protocol is invalid"})
	}()

	cfg := config.Default()
	cfg.ZoneWriterEnabled = true
	cfg.ZoneWriterSocketPath = socketPath
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.VerifyDesiredStateSignature = true
	cfg.DesiredStateExpiryEnforced = true
	cfg.RequireZoneDeliveryFences = true
	check := ZoneWriterGateway(cfg)
	if check.Status != StatusPass {
		t.Fatalf("zone writer probe check = %#v, want pass", check)
	}
	if err := <-probed; err != nil {
		t.Fatalf("writer probe exchange: %v", err)
	}
}

func TestManagerReachableWithConfigValidatesConfiguredCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Fatalf("health probe path = %q, want /healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	caPath := filepath.Join(t.TempDir(), "manager-ca.pem")
	cert := server.Certificate()
	if cert == nil {
		t.Fatal("test server did not expose its certificate")
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}

	cfg := config.Default()
	cfg.ManagerURL = server.URL
	cfg.CACertPath = caPath
	cfg.AuthMode = "bearer"
	check := ManagerReachableWithConfig(cfg)
	if check.Status != StatusPass {
		t.Fatalf("configured-CA Manager probe = %#v, want pass", check)
	}
}

func TestManagerReachableRejectsRedirectBeforeFollowing(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/healthz?token=secret-node-token", http.StatusTemporaryRedirect)
	}))
	defer manager.Close()

	check := ManagerReachable(manager.URL)
	if check.Status != StatusWarn || check.Detail != "manager redirect rejected" {
		t.Fatalf("redirecting Manager probe = %#v, want generic redirect warning", check)
	}
	if strings.Contains(check.Detail, "secret-node-token") || strings.Contains(check.Detail, target.URL) {
		t.Fatalf("redirecting Manager probe exposed redirect target: %#v", check)
	}
	if redirected {
		t.Fatal("Manager preflight followed a redirect away from the configured Manager")
	}
}

func TestManagerReachableRejectsAmbiguousOrUnsafeManagerURL(t *testing.T) {
	for _, managerURL := range []string{
		" https://manager.internal:8443",
		"https://agent:secret@manager.internal:8443",
		"https://manager.internal:8443/hexdns",
		"https://manager.internal:8443?mode=mtls",
		"https://manager.internal:8443?",
		"https://manager.internal:8443/#fragment",
		"https://manager.internal:8443/\napi",
		"https://manager.internal:8443/\ufffd",
		"https://manager.internal:8443/" + string([]byte{0xff}),
		"https://0.0.0.0:8443",
		"https://[::]:8443",
		"https://[::ffff:0.0.0.0]:8443",
		"https://224.0.0.1:8443",
		"https://[ff02::1]:8443",
		"https://[::ffff:224.0.0.1]:8443",
	} {
		t.Run(managerURL, func(t *testing.T) {
			cfg := config.Default()
			cfg.ManagerURL = managerURL
			cfg.AuthMode = "bearer"
			check := ManagerReachableWithConfig(cfg)
			if check.Status != StatusFail {
				t.Fatalf("ManagerReachableWithConfig = %#v, want fail-closed config result", check)
			}
		})
	}
}

func TestManagerHealthURLAcceptsRootPathCompatibility(t *testing.T) {
	got, err := managerHealthURL("http://manager.internal:8080/")
	if err != nil {
		t.Fatalf("managerHealthURL rejected root-path Manager URL: %v", err)
	}
	if got != "http://manager.internal:8080/healthz" {
		t.Fatalf("managerHealthURL = %q, want root replaced with /healthz", got)
	}
}

func TestManagerReachableWithConfigFailsClosedForRequiredMTLSMaterial(t *testing.T) {
	cfg := config.Default()
	cfg.ManagerURL = "https://manager.invalid:8443"
	cfg.AuthMode = "mtls"
	cfg.RequireMTLS = true
	cfg.StateDir = t.TempDir()

	check := ManagerReachableWithConfig(cfg)
	if check.Status != StatusFail {
		t.Fatalf("missing mTLS material probe = %#v, want fail", check)
	}
	if check.Detail == "" || !containsAny(check.Detail, "manager-ca.pem", "node certificate") {
		t.Fatalf("missing mTLS material detail = %q, want a trust-material error", check.Detail)
	}
}

func TestManagerReachableWithConfigRejectsNonExactAuthModeBeforeTLSMaterial(t *testing.T) {
	for _, authMode := range []string{" mtls ", "MTLS"} {
		t.Run(authMode, func(t *testing.T) {
			cfg := config.Default()
			cfg.ManagerURL = "https://manager.invalid:8443"
			cfg.AuthMode = authMode
			cfg.RequireMTLS = true
			cfg.StateDir = t.TempDir()

			check := ManagerReachableWithConfig(cfg)
			if check.Status != StatusFail || !strings.Contains(check.Detail, "authMode must be bearer, auto, or mtls") {
				t.Fatalf("non-exact auth mode Manager probe = %#v, want fail-closed auth-mode result", check)
			}
		})
	}
}

func containsAny(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}
