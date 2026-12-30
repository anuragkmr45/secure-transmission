package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	agentapply "hexdns.local/agent/internal/apply"
	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/diagnostics"
	"hexdns.local/agent/internal/dnsprobe"
	"hexdns.local/agent/internal/enrollment"
	"hexdns.local/agent/internal/health"
	"hexdns.local/agent/internal/mtls"
	"hexdns.local/agent/internal/preflight"
	"hexdns.local/agent/internal/reconcile"
	"hexdns.local/agent/internal/renderer"
	"hexdns.local/agent/internal/resolvercache"
	"hexdns.local/agent/internal/service"
	agentsigning "hexdns.local/agent/internal/signing"
	"hexdns.local/agent/internal/state"
)

var buildVersion = "development"

const (
	maxManagerPreflightDetailBytes     = 4096
	maxDesiredStateNonceBytes          = 128
	maxDesiredStateNodeIDBytes         = 128
	maxEnrollmentCredentialPrefixBytes = 128
)

// agentStateMu serializes the long-lived reconciliation and certificate
// renewal read-modify-write paths. Both persist the same state.json document;
// without one process-local critical section a successful renewal could be
// overwritten by a concurrent reconciliation snapshot (or vice versa).
var agentStateMu sync.Mutex

var productVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$`)

func main() {
	if buildVersion != "development" && !productVersionPattern.MatchString(buildVersion) {
		fmt.Fprintln(os.Stderr, "embedded product version is invalid")
		os.Exit(2)
	}
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		if err := runCommand(os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := runLegacy(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func runLegacy(args []string) error {
	fs := flag.NewFlagSet("hexdns-agent", flag.ExitOnError)
	configPath := fs.String("config", "", "path to agent JSON config")
	healthOnly := fs.Bool("health", false, "print local health and exit")
	preflightOnly := fs.Bool("preflight", false, "run preflight checks and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if err := recoverPendingCertificateRotation(cfg); err != nil {
		return err
	}
	if *healthOnly {
		writeJSON(health.Local())
		return nil
	}
	if *preflightOnly {
		writeJSON(preflight.Run(cfg))
		return nil
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	return runAgentWithSignals(cfg, logger)
}

func runCommand(command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	configPath := fs.String("config", "", "path to agent JSON config")
	version := fs.String("version", "", "config version for apply command")
	redacted := fs.Bool("redacted", false, "redact secret-like values")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if command == "version" {
		writeJSON(map[string]any{
			"product":   "HexDNS Airgap",
			"component": "agent",
			"version":   buildVersion,
		})
		return nil
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if err := recoverPendingCertificateRotation(cfg); err != nil {
		return err
	}
	switch command {
	case "run":
		logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		return runAgentWithSignals(cfg, logger)
	case "enroll":
		return cmdEnroll(cfg)
	case "poll-once":
		return cmdPollOnce(cfg)
	case "render":
		return cmdRender(cfg)
	case "apply":
		return cmdApply(cfg, *version)
	case "rollback":
		return cmdRollback(cfg)
	case "cert-info":
		return cmdCertInfo(cfg)
	case "cert-renew":
		return cmdCertRenew(cfg)
	case "credential-rotate":
		return cmdCredentialRotate(cfg)
	case "metrics":
		cmdMetrics(cfg)
		return nil
	case "diagnostics":
		cmdDiagnostics(cfg)
		return nil
	case "config-dump":
		if *redacted {
			writeJSON(diagnostics.RedactedConfig(cfg))
		} else {
			writeJSON(cfg)
		}
		return nil
	case "health":
		writeJSON(health.Local())
		return nil
	case "preflight":
		return cmdPreflight(cfg)
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

func runAgentWithSignals(cfg config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgent(ctx, cfg, logger)
}

func runAgent(parent context.Context, cfg config.Config, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if parent.Err() != nil {
		return nil
	}
	if _, err := exactStateDir(cfg.StateDir); err != nil {
		return err
	}
	if err := validateCommandProductionPosture(cfg); err != nil {
		return err
	}
	if _, err := operationalClientForConfig(cfg); err != nil {
		return fmt.Errorf("configure operational Manager client: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	server := service.New(cfg, logger)
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen for agent HTTP server: %w", err)
	}
	defer listener.Close()
	serverErrors := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serverErrors <- err
	}()

	loop := reconcile.Loop{
		Interval:       time.Duration(cfg.PollIntervalSeconds) * time.Second,
		RetryMin:       time.Duration(cfg.PollRetryMinSeconds) * time.Second,
		RetryMax:       time.Duration(cfg.PollRetryMaxSeconds) * time.Second,
		JitterFraction: float64(cfg.PollJitterPercent) / 100,
	}
	loopErrors := make(chan error, 1)
	go func() {
		loopErrors <- loop.Run(ctx, func(pollCtx context.Context) error {
			err := cmdPollOnceContext(pollCtx, cfg)
			if err != nil {
				logger.Warn("agent reconciliation failed", "reason", reconciliationErrorClass(err))
			} else {
				logger.Info("agent reconciliation completed")
			}
			return err
		})
	}()
	startCertificateRenewalLoop(ctx, cfg, logger)
	startCredentialRotationLoop(ctx, cfg, logger)

	logger.Info("starting hexdns agent", "listen_addr", cfg.ListenAddr, "poll_interval_seconds", cfg.PollIntervalSeconds)
	var runErr error
	select {
	case <-parent.Done():
	case err := <-serverErrors:
		if err != nil {
			runErr = fmt.Errorf("agent HTTP server stopped unexpectedly: %w", err)
		} else if parent.Err() == nil {
			runErr = fmt.Errorf("agent HTTP server stopped unexpectedly")
		}
	case err := <-loopErrors:
		if err != nil {
			runErr = fmt.Errorf("agent reconciliation loop stopped unexpectedly: %w", err)
		} else if parent.Err() == nil {
			runErr = fmt.Errorf("agent reconciliation loop stopped unexpectedly")
		}
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = fmt.Errorf("shut down agent HTTP server: %w", err)
	}
	logger.Info("hexdns agent stopped")
	return runErr
}

func cmdPreflight(cfg config.Config) error {
	checks := preflight.Run(cfg)
	writeJSON(checks)
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return nil
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure Manager client: %w", err)
	}
	report := enrollment.PreflightResult{
		NodeID: st.NodeID,
		Checks: make([]enrollment.PreflightCheck, 0, len(checks)),
	}
	for _, check := range checks {
		report.Checks = append(report.Checks, managerPreflightCheck(check))
	}
	return client.Preflight(context.Background(), st.NodeCredential, report)
}

func managerPreflightCheck(check preflight.Check) enrollment.PreflightCheck {
	return enrollment.PreflightCheck{
		Name:     check.Name,
		Severity: string(check.Status),
		Status:   string(check.Status),
		Detail:   sanitizeManagerPreflightDetail(check.Detail),
	}
}

func sanitizeManagerPreflightDetail(detail string) string {
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, detail)
	detail = strings.TrimSpace(detail)
	if len(detail) <= maxManagerPreflightDetailBytes {
		return detail
	}
	var builder strings.Builder
	for _, r := range detail {
		if builder.Len()+len(string(r)) > maxManagerPreflightDetailBytes {
			break
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}

func cmdEnroll(cfg config.Config) error {
	if err := validateCommandProductionPosture(cfg); err != nil {
		return err
	}
	token := cfg.EnrollmentToken
	if !enrollment.ValidNodeCredential(token) {
		return fmt.Errorf("enrollment token is required in config or HEXDNS_AGENT_ENROLLMENT_TOKEN")
	}
	credentialFile, hasCredentialFile, err := configuredNodeCredentialFile(cfg.NodeCredentialFile)
	if err != nil {
		return err
	}
	if hasCredentialFile {
		if err := validateNodeCredentialFileForWrite(credentialFile, false); err != nil {
			return fmt.Errorf("validate node credential file: %w", err)
		}
	}
	certPaths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return err
	}
	csrPEM := ""
	if wantsCertificate(cfg) {
		csrPEM, err = mtls.EnsureKeyAndCSR(certPaths, cfg.Hostname, []string{cfg.Hostname}, nil)
		if err != nil {
			return err
		}
	}
	client, err := enrollmentClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure Manager enrollment client: %w", err)
	}
	result, err := client.Enroll(context.Background(), newEnrollmentRequest(cfg, token, csrPEM))
	if err != nil {
		return err
	}
	certificateFingerprint := result.CertificateFingerprint
	certificateExpiresAt := result.CertificateExpiresAt
	if cfg.AuthMode == "mtls" && strings.TrimSpace(result.NodeCertificate) == "" {
		return errors.New("mTLS enrollment did not return a node certificate")
	}
	if !enrollment.ValidNodeIdentity(result.Node.ID) {
		return errors.New("enrollment node identity is invalid")
	}
	if !enrollment.ValidNodeCredential(result.NodeCredential) {
		return errors.New("enrollment node credential is invalid")
	}
	if !enrollment.ValidCredentialPrefix(result.CredentialPrefix) {
		return errors.New("enrollment credential prefix is invalid")
	}
	if result.NodeCertificate != "" {
		if err := mtls.ValidateNodeCertificateIdentity(result.NodeCertificate, cfg.Hostname); err != nil {
			return fmt.Errorf("validate enrolled node certificate identity: %w", err)
		}
		info, err := mtls.CertificateInfoFromPEM(result.NodeCertificate)
		if err != nil {
			return fmt.Errorf("read enrolled certificate metadata: %w", err)
		}
		if err := validateCertificateResultMetadata(result.CertificateFingerprint, result.CertificateExpiresAt, info); err != nil {
			return err
		}
		if err := mtls.StoreCertificates(certPaths, result.NodeCertificate, result.CACertificate); err != nil {
			return err
		}
		certificateFingerprint = info.Fingerprint
		certificateExpiresAt = info.NotAfter
	}
	nodeCredential := result.NodeCredential
	if hasCredentialFile {
		if err := writeNodeCredentialFile(credentialFile, result.NodeCredential); err != nil {
			return fmt.Errorf("persist enrolled node credential file: %w", err)
		}
		nodeCredential = ""
	}
	st := state.State{
		NodeID:              result.Node.ID,
		NodeCredential:      nodeCredential,
		CredentialPrefix:    result.CredentialPrefix,
		CredentialExpiresAt: result.CredentialExpiresAt,
		CertFingerprint:     certificateFingerprint,
		CertExpiresAt:       certificateExpiresAt,
	}
	if err := state.Save(cfg.StateDir, st); err != nil {
		return err
	}
	writeJSON(map[string]any{
		"status":                 "enrolled",
		"nodeId":                 result.Node.ID,
		"credentialPrefix":       result.CredentialPrefix,
		"certificateFingerprint": certificateFingerprint,
		"certificateExpiresAt":   certificateExpiresAt,
		"statePath":              state.Path(cfg.StateDir),
	})
	return nil
}

func newEnrollmentRequest(cfg config.Config, token string, csrPEM string) enrollment.Request {
	return enrollment.Request{
		Token:        token,
		Hostname:     cfg.Hostname,
		Roles:        cfg.Roles,
		Capabilities: agentCapabilities(cfg),
		Site:         cfg.Site,
		AgentVersion: buildVersion,
		CSRPem:       csrPEM,
	}
}

func cmdPollOnce(cfg config.Config) error {
	err := cmdPollOnceContext(context.Background(), cfg)
	var unavailable *managerUnavailableError
	if errors.As(err, &unavailable) {
		return nil
	}
	return err
}

type managerUnavailableError struct {
	cause error
}

type pendingResolverCacheResult struct {
	TaskID         string                                     `json:"taskId"`
	ClaimExpiresAt string                                     `json:"claimExpiresAt"`
	Result         enrollment.ResolverCacheInvalidationResult `json:"result"`
}

func (err *managerUnavailableError) Error() string {
	return fmt.Sprintf("manager unavailable: %v", err.cause)
}

func (err *managerUnavailableError) Unwrap() error {
	return err.cause
}

func reconciliationErrorClass(err error) string {
	var unavailable *managerUnavailableError
	if errors.As(err, &unavailable) {
		return "manager_unavailable"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "canceled_or_timed_out"
	}
	return "reconciliation_failed"
}

func cmdPollOnceContext(ctx context.Context, cfg config.Config) error {
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return err
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure Manager client: %w", err)
	}
	if st.PendingApplyResultJSON != "" {
		if err := deliverPendingApplyResult(ctx, client, cfg.StateDir, &st); err != nil {
			writeJSON(map[string]any{"status": "apply_result_delivery_pending", "message": "Manager has not acknowledged the previous apply result"})
			return fmt.Errorf("deliver pending apply result: %w", err)
		}
	}
	if st.PendingResolverCacheResultJSON != "" {
		if err := deliverPendingResolverCacheResult(ctx, client, cfg.StateDir, &st); err != nil {
			writeJSON(map[string]any{"status": "resolver_cache_result_delivery_pending", "message": "Manager has not acknowledged the previous resolver cache result"})
		}
	}
	if cfg.ResolverCacheInvalidationEnabled && st.PendingResolverCacheResultJSON == "" {
		_ = processResolverCacheInvalidation(ctx, client, cfg, &st)
	}
	desired, err := client.DesiredState(ctx, st.NodeCredential)
	if err != nil {
		if errors.Is(err, enrollment.ErrNoDesiredState) {
			st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
			st.LastReconcileStatus = "no_desired_state"
			if persistErr := state.Save(cfg.StateDir, st); persistErr != nil {
				return fmt.Errorf("persist idle reconciliation state: %w", persistErr)
			}
			_ = sendHeartbeat(ctx, client, cfg, st, nil, nil, nil, "", "skipped", "skipped", "")
			writeJSON(map[string]any{"status": "no_desired_state", "activeConfigVersion": st.ActiveConfigVersion})
			return nil
		}
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = "manager_unavailable"
		persistErr := state.Save(cfg.StateDir, st)
		writeJSON(map[string]any{"status": "manager_unavailable", "message": "Manager desired-state request failed", "activeConfigVersion": st.ActiveConfigVersion})
		unavailable := &managerUnavailableError{cause: err}
		if persistErr != nil {
			return fmt.Errorf("persist manager-unavailable state: %w", persistErr)
		}
		return unavailable
	}
	workCtx, leaseRenewer, err := startDesiredStateLeaseRenewer(ctx, client, st.NodeCredential, desired)
	if err != nil {
		return fmt.Errorf("start desired-state lease renewal: %w", err)
	}
	if leaseRenewer != nil {
		defer leaseRenewer.Stop()
	}
	signatureStatus := "failed"
	err = verifyDesiredStateScope(st.NodeID, desired)
	if err == nil {
		signatureStatus, err = verifyDesiredState(cfg, desired)
	}
	if err != nil {
		if st.PendingConfigVersion == "" && desired.ConfigVersion != "" {
			st.LastAttemptedConfigVersion = desired.ConfigVersion
			st.LastAttemptStatus = state.AttemptStatusFailed
		}
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = "verification_failed"
		persistErr := state.Save(cfg.StateDir, st)
		leaseErr := leaseRenewer.Stop()
		if leaseErr == nil {
			_ = client.ConfigApplyResult(ctx, st.NodeCredential, enrollment.ConfigApplyResult{
				DeliveryID:         desired.Nonce,
				DeliveryClaimToken: desired.DeliveryClaimToken,
				ConfigVersion:      desired.ConfigVersion,
				Status:             "failed",
				SignatureStatus:    "failed",
				Result:             map[string]any{"error": err.Error()},
			})
		}
		_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"desired state verification failed"}, []string{err.Error()}, signatureStatus, "", "", "")
		if persistErr != nil {
			return errors.Join(err, fmt.Errorf("persist verification failure: %w", persistErr))
		}
		if leaseErr != nil {
			return errors.Join(err, leaseErr)
		}
		return err
	}
	if desired.Nonce != "" && desired.ConfigVersion != "" {
		duplicate, retainErr := retainDesiredDelivery(cfg.StateDir, &st, desired)
		if retainErr != nil {
			st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
			st.LastReconcileStatus = "delivery_rejected"
			if persistErr := state.Save(cfg.StateDir, st); persistErr != nil {
				return errors.Join(fmt.Errorf("reject desired-state delivery identity: %w", retainErr), fmt.Errorf("persist delivery rejection: %w", persistErr))
			}
			_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"desired-state delivery identity or ordering was rejected"}, nil, signatureStatus, "blocked", "blocked", "")
			return fmt.Errorf("reject desired-state delivery identity: %w", retainErr)
		}
		if duplicate {
			entry, ok := state.FindDelivery(st, desired.Nonce)
			if !ok {
				return errors.New("retained desired-state delivery disappeared")
			}
			if entry.Status == state.InboxStatusCompleted || entry.Status == state.InboxStatusRejected {
				st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
				st.LastReconcileStatus = "delivery_already_terminal"
				if err := state.Save(cfg.StateDir, st); err != nil {
					return fmt.Errorf("persist terminal delivery replay: %w", err)
				}
				_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"terminal desired-state delivery replay was ignored; publish a new generation to retry"}, nil, signatureStatus, "skipped", "skipped", "")
				writeJSON(map[string]any{"status": "delivery_already_terminal", "configVersion": st.ActiveConfigVersion})
				return nil
			}
		}
	}
	disk, err := readDiskState(cfg.StateDir)
	if err != nil {
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = "disk_state_failed"
		if persistErr := state.Save(cfg.StateDir, st); persistErr != nil {
			return errors.Join(err, fmt.Errorf("persist disk-state failure: %w", persistErr))
		}
		return err
	}
	decision := reconcile.DecideAttempt(st, desired.ConfigVersion, disk)
	switch decision {
	case reconcile.AttemptNoopEmpty, reconcile.AttemptNoopActive:
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = string(decision)
		if decision == reconcile.AttemptNoopActive && deliveryNeedsTerminalResult(st, desired.Nonce) {
			probeResults, probeStatus, healthGateStatus := observeCurrentDNSActivationContext(workCtx, cfg, desired)
			leaseErr := leaseRenewer.Stop()
			if leaseErr != nil {
				healthGateStatus = "failed"
			}
			status := "succeeded"
			message := "desired delivery already matches the verified active and last-known-good version"
			if !healthGateAccepts(healthGateStatus) {
				status = "failed"
				message = "active configuration did not pass the required DNS observation"
				st.LastReconcileStatus = "noop_activation_observation_failed"
			}
			if err := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
				DeliveryID:         desired.Nonce,
				DeliveryClaimToken: desired.DeliveryClaimToken,
				ConfigVersion:      desired.ConfigVersion,
				Status:             status,
				SignatureStatus:    signatureStatus,
				HealthGateStatus:   healthGateStatus,
				DNSProbeStatus:     probeStatus,
				Result: map[string]any{
					"message":   message,
					"noop":      true,
					"dnsProbes": probeResults,
				},
			}); err != nil {
				return err
			}
			serviceHealth := serviceHealthFromResults(nil, probeResults)
			_ = client.ServiceHealth(ctx, st.NodeCredential, serviceHealth)
			_ = sendHeartbeat(ctx, client, cfg, st, serviceHealth, nil, nil, signatureStatus, healthGateStatus, "skipped", "")
			if leaseErr != nil {
				return leaseErr
			}
			if status == "failed" {
				return errors.New("active configuration failed required DNS observation")
			}
			writeJSON(map[string]any{"status": "noop", "configVersion": st.ActiveConfigVersion, "decision": decision})
			return nil
		}
		if err := state.Save(cfg.StateDir, st); err != nil {
			return err
		}
		_ = sendHeartbeat(ctx, client, cfg, st, nil, nil, nil, signatureStatus, "skipped", "skipped", "")
		writeJSON(map[string]any{"status": "noop", "configVersion": st.ActiveConfigVersion, "decision": decision})
		return nil
	case reconcile.AttemptSkipProcessed:
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = string(decision)
		if deliveryNeedsTerminalResult(st, desired.Nonce) {
			if err := leaseRenewer.Stop(); err != nil {
				return err
			}
			if err := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
				DeliveryID:         desired.Nonce,
				DeliveryClaimToken: desired.DeliveryClaimToken,
				ConfigVersion:      desired.ConfigVersion,
				Status:             "failed",
				SignatureStatus:    signatureStatus,
				Result: map[string]any{
					"message": "config version was already processed; publish a new immutable version to retry",
				},
			}); err != nil {
				return err
			}
			writeJSON(map[string]any{"status": "skipped_processed", "configVersion": desired.ConfigVersion})
			return nil
		}
		if err := state.Save(cfg.StateDir, st); err != nil {
			return err
		}
		_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"desired config version was already processed; publish a new immutable version to retry"}, nil, signatureStatus, "skipped", "skipped", "")
		writeJSON(map[string]any{"status": "skipped_processed", "configVersion": desired.ConfigVersion})
		return nil
	case reconcile.AttemptRecoverComplete:
		probeResults, probeStatus, healthGateStatus := observeCurrentDNSActivationContext(workCtx, cfg, desired)
		leaseErr := leaseRenewer.Stop()
		if leaseErr != nil {
			healthGateStatus = "failed"
		}
		if !healthGateAccepts(healthGateStatus) {
			markTerminalAttempt(&st, desired.ConfigVersion, state.AttemptStatusFailed, "recovery_activation_observation_failed")
			persistErr := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
				DeliveryID:         desired.Nonce,
				DeliveryClaimToken: desired.DeliveryClaimToken,
				ConfigVersion:      desired.ConfigVersion,
				Status:             "failed",
				SignatureStatus:    signatureStatus,
				HealthGateStatus:   healthGateStatus,
				DNSProbeStatus:     probeStatus,
				Result: map[string]any{
					"recovered": false,
					"message":   "completed disk apply did not pass the required DNS observation",
					"dnsProbes": probeResults,
				},
			})
			serviceHealth := serviceHealthFromResults(nil, probeResults)
			_ = client.ServiceHealth(ctx, st.NodeCredential, serviceHealth)
			_ = sendHeartbeat(ctx, client, cfg, st, serviceHealth, []string{"completed disk apply failed required DNS observation"}, nil, signatureStatus, healthGateStatus, "recovered", "")
			observationErr := errors.New("completed disk apply failed required DNS observation")
			if persistErr != nil {
				observationErr = errors.Join(observationErr, persistErr)
			}
			if leaseErr != nil {
				observationErr = errors.Join(observationErr, leaseErr)
			}
			return observationErr
		}
		st.ActiveConfigVersion = desired.ConfigVersion
		st.LastKnownGoodVersion = desired.ConfigVersion
		st.PendingConfigVersion = ""
		st.PendingApplyPhase = ""
		st.LastAttemptedConfigVersion = desired.ConfigVersion
		st.LastAttemptStatus = state.AttemptStatusRecovered
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = string(decision)
		if err := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
			DeliveryID:         desired.Nonce,
			DeliveryClaimToken: desired.DeliveryClaimToken,
			ConfigVersion:      desired.ConfigVersion,
			Status:             "succeeded",
			SignatureStatus:    signatureStatus,
			HealthGateStatus:   healthGateStatus,
			DNSProbeStatus:     probeStatus,
			Result: map[string]any{
				"recovered": true,
				"message":   "recovered completed apply from verified active and last-known-good disk state",
				"dnsProbes": probeResults,
			},
		}); err != nil {
			return err
		}
		_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"recovered completed apply from verified active and last-known-good disk state"}, nil, signatureStatus, "passed", "recovered", "")
		writeJSON(map[string]any{"status": "recovered", "configVersion": desired.ConfigVersion})
		return nil
	case reconcile.AttemptBlockUncertain:
		st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
		st.LastReconcileStatus = string(decision)
		if err := state.Save(cfg.StateDir, st); err != nil {
			return err
		}
		_ = sendHeartbeat(ctx, client, cfg, st, nil, []string{"reconciliation blocked because persisted and on-disk apply state are uncertain"}, nil, signatureStatus, "blocked", "blocked", "")
		return fmt.Errorf("reconciliation blocked for config version %q: manual recovery or rollback is required", desired.ConfigVersion)
	case reconcile.AttemptProcess:
		// Continue with staging, validation, and activation below.
	default:
		return fmt.Errorf("unsupported reconciliation decision %q", decision)
	}

	if err := leaseRenewer.Err(); err != nil {
		return err
	}
	manifest, err := renderer.WriteStaged(cfg.StateDir, renderer.InputFromDesired(desired))
	if err != nil {
		markTerminalAttempt(&st, desired.ConfigVersion, state.AttemptStatusFailed, "render_failed")
		if leaseErr := leaseRenewer.Stop(); leaseErr != nil {
			if saveErr := state.Save(cfg.StateDir, st); saveErr != nil {
				return errors.Join(err, leaseErr, saveErr)
			}
			return errors.Join(err, leaseErr)
		}
		persistErr := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
			DeliveryID:         desired.Nonce,
			DeliveryClaimToken: desired.DeliveryClaimToken,
			ConfigVersion:      desired.ConfigVersion,
			Status:             "failed",
			Result:             map[string]any{"error": err.Error()},
		})
		if persistErr != nil {
			return errors.Join(err, persistErr)
		}
		return err
	}
	controller := serviceController(cfg)
	services := service.ServicesForRoles(desired.Roles)
	validation := agentapply.ValidateStaged(cfg.StateDir, desired.ConfigVersion, desired.Roles, cfg.EnableConfigValidation)
	serviceValidation := runServiceValidationContext(workCtx, cfg, controller, services)
	probeConfigurationErr := validateRequiredDesiredStateDNSProbeConfiguration(cfg, desired)
	if validation.Status == "failed" || hasFailedServiceResult(serviceValidation) || probeConfigurationErr != nil {
		healthGateStatus := "failed"
		probeStatus := "not_run"
		if probeConfigurationErr != nil {
			probeStatus = "failed"
		}
		markTerminalAttempt(&st, desired.ConfigVersion, state.AttemptStatusFailed, "validation_failed")
		leaseErr := leaseRenewer.Stop()
		var persistErr error
		if leaseErr == nil {
			persistErr = persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, enrollment.ConfigApplyResult{
				DeliveryID:          desired.Nonce,
				DeliveryClaimToken:  desired.DeliveryClaimToken,
				ConfigVersion:       desired.ConfigVersion,
				Status:              "failed",
				SignatureStatus:     signatureStatus,
				HealthGateStatus:    healthGateStatus,
				ServiceReloadStatus: serviceReloadStatusFromResults(nil),
				ValidationStatus:    aggregateValidationStatus(validation, serviceValidation),
				DNSProbeStatus:      probeStatus,
				StartedAt:           time.Now().UTC().Format(time.RFC3339Nano),
				FinishedAt:          time.Now().UTC().Format(time.RFC3339Nano),
				Result: map[string]any{
					"validation":        validation,
					"serviceValidation": serviceValidation,
					"dnsProbeConfig":    probeStatus,
					"manifestChecksum":  manifest.Checksum,
				},
			})
		} else {
			persistErr = state.Save(cfg.StateDir, st)
		}
		_ = sendHeartbeat(ctx, client, cfg, st, serviceHealthFromResults(serviceValidation, nil), []string{"config or required DNS probe validation failed"}, nil, signatureStatus, healthGateStatus, "not_run", "")
		validationErr := validation.Err()
		if validationErr == nil && hasFailedServiceResult(serviceValidation) {
			validationErr = fmt.Errorf("service validation failed")
		}
		if validationErr == nil {
			validationErr = probeConfigurationErr
		}
		if persistErr != nil {
			return errors.Join(validationErr, persistErr)
		}
		if leaseErr != nil {
			return errors.Join(validationErr, leaseErr)
		}
		return validationErr
	}

	st.LastAttemptedConfigVersion = desired.ConfigVersion
	st.LastAttemptStatus = ""
	st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
	st.LastReconcileStatus = "processing"
	if cfg.AllowApply {
		st.PendingConfigVersion = desired.ConfigVersion
		st.PendingApplyPhase = state.ApplyPhaseApplying
		st.LastReconcileStatus = state.ApplyPhaseApplying
		if desired.Nonce != "" {
			if err := state.MarkDeliveryApplying(&st, desired.Nonce, st.LastReconcileAt); err != nil {
				return fmt.Errorf("mark desired delivery applying: %w", err)
			}
		}
	}
	if err := state.Save(cfg.StateDir, st); err != nil {
		return fmt.Errorf("persist pre-apply state: %w", err)
	}
	if err := leaseRenewer.Err(); err != nil {
		return err
	}

	result, err := agentapply.PromoteStaged(cfg.StateDir, desired.ConfigVersion, cfg.AllowApply)
	status := result.Status
	if err != nil {
		status = "failed"
	}
	var serviceActions []service.Result
	var rollbackServiceActions []service.Result
	var probeResults []dnsprobe.Result
	writerReport := writerApplyReport{Status: "skipped"}
	if status == "succeeded" {
		serviceActions = runServiceActionsContext(workCtx, cfg, controller, services)
		if !hasFailedServiceResult(serviceActions) {
			writerReport, err = applyDesiredStateWriter(workCtx, cfg, desired)
			if err != nil {
				status = "failed"
			}
		}
		if status == "succeeded" {
			probeResults = runDesiredStateDNSProbesContext(workCtx, cfg, desired)
		}
	}
	healthGateStatus := runHealthGateV2(cfg, desired, result, validation, serviceValidation, serviceActions, probeResults)
	if writerReport.Status == "failed" {
		healthGateStatus = "failed"
	}
	if leaseErr := leaseRenewer.Stop(); leaseErr != nil {
		healthGateStatus = "failed"
		if err == nil {
			err = leaseErr
		} else {
			err = errors.Join(err, leaseErr)
		}
	}
	rollbackStatus := ""
	shouldRollbackFailedApply := status == "succeeded" && !healthGateAccepts(healthGateStatus)
	if writerReport.Status == "failed" && result.Status == "succeeded" {
		shouldRollbackFailedApply = true
	}
	if shouldRollbackFailedApply {
		status = "failed"
		if cfg.AutoRollbackOnHealthFailure && cfg.AllowRollback {
			rollbackResult, recoveredStatus, recoveryActions := rollbackAfterHealthFailure(workCtx, cfg, controller, services)
			rollbackStatus = recoveredStatus
			rollbackServiceActions = recoveryActions
			if rollbackResult.Status == "succeeded" {
				st.ActiveConfigVersion = rollbackResult.ConfigVersion
				st.LastKnownGoodVersion = rollbackResult.ConfigVersion
				st.PendingConfigVersion = ""
				st.PendingApplyPhase = ""
			}
		}
	}
	if status == "succeeded" {
		if markErr := agentapply.MarkLastKnownGood(cfg.StateDir, desired.ConfigVersion); markErr != nil {
			status = "failed"
			err = markErr
		}
	}
	if status == "succeeded" {
		st.ActiveConfigVersion = desired.ConfigVersion
		st.LastKnownGoodVersion = desired.ConfigVersion
		st.PendingConfigVersion = ""
		st.PendingApplyPhase = ""
		st.LastAttemptedConfigVersion = desired.ConfigVersion
		st.LastAttemptStatus = state.AttemptStatusSucceeded
		st.LastReconcileStatus = "succeeded"
		if info, infoErr := certInfoIfAvailable(cfg); infoErr == nil {
			st.CertFingerprint = info.Fingerprint
			st.CertExpiresAt = info.NotAfter
		}
	} else if status == "dry_run" {
		st.PendingConfigVersion = ""
		st.PendingApplyPhase = ""
		st.LastAttemptedConfigVersion = desired.ConfigVersion
		st.LastAttemptStatus = state.AttemptStatusDryRun
		st.LastReconcileStatus = "dry_run"
	} else {
		st.LastAttemptedConfigVersion = desired.ConfigVersion
		st.LastAttemptStatus = state.AttemptStatusFailed
		st.LastReconcileStatus = "failed"
	}
	st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
	applyReport := enrollment.ConfigApplyResult{
		DeliveryID:          desired.Nonce,
		DeliveryClaimToken:  desired.DeliveryClaimToken,
		ConfigVersion:       desired.ConfigVersion,
		Status:              managerApplyStatus(status),
		SignatureStatus:     signatureStatus,
		HealthGateStatus:    healthGateStatus,
		ServiceReloadStatus: serviceReloadStatusFromResults(append(append([]service.Result{}, serviceActions...), rollbackServiceActions...)),
		RollbackStatus:      rollbackStatus,
		ValidationStatus:    aggregateValidationStatus(validation, serviceValidation),
		DNSProbeStatus:      applyDNSProbeStatus(cfg, status, probeResults),
		CertFingerprint:     st.CertFingerprint,
		StartedAt:           result.StartedAt,
		FinishedAt:          result.FinishedAt,
		Result: map[string]any{
			"message":                result.Message,
			"dryRun":                 result.DryRun,
			"manifestChecksum":       manifest.Checksum,
			"validation":             validation,
			"serviceValidation":      serviceValidation,
			"servicePlan":            controller.Plan(desired.Roles),
			"serviceActions":         serviceActions,
			"rollbackServiceActions": rollbackServiceActions,
			"dnsProbes":              probeResults,
			"serviceReload":          serviceReloadStatusFromResults(serviceActions),
			"rollbackServiceReload":  serviceReloadStatusFromResults(rollbackServiceActions),
			"healthGate":             healthGateStatus,
			"rollback":               rollbackStatus,
			"zoneWriter":             writerReport,
		},
	}
	if persistErr := persistAndTryApplyResult(ctx, client, cfg.StateDir, &st, applyReport); persistErr != nil {
		status = "failed"
		if err == nil {
			err = fmt.Errorf("persist apply result state: %w", persistErr)
		} else {
			err = errors.Join(err, fmt.Errorf("persist apply result state: %w", persistErr))
		}
	}
	allServiceResults := append([]service.Result{}, serviceValidation...)
	allServiceResults = append(allServiceResults, serviceActions...)
	allServiceResults = append(allServiceResults, rollbackServiceActions...)
	serviceHealth := serviceHealthFromResults(allServiceResults, probeResults)
	_ = client.ServiceHealth(ctx, st.NodeCredential, serviceHealth)
	_ = sendHeartbeat(ctx, client, cfg, st, serviceHealth, nil, nil, signatureStatus, healthGateStatus, serviceReloadStatusFromResults(append(append([]service.Result{}, serviceActions...), rollbackServiceActions...)), rollbackStatus)
	writeJSON(map[string]any{
		"status":            status,
		"apply":             result,
		"validation":        validation,
		"serviceValidation": serviceValidation,
		"serviceActions":    serviceActions,
		"dnsProbes":         probeResults,
		"healthGate":        healthGateStatus,
		"rollback":          rollbackStatus,
	})
	if status == "failed" && err == nil {
		return fmt.Errorf("agent apply failed healthGate=%s", healthGateStatus)
	}
	return err
}

func readDiskState(stateDir string) (reconcile.DiskState, error) {
	activeVersion, err := agentapply.ActiveConfigVersion(stateDir)
	if err != nil {
		return reconcile.DiskState{}, fmt.Errorf("read active config version: %w", err)
	}
	lastKnownGoodVersion, err := agentapply.LastKnownGoodVersion(stateDir)
	if err != nil {
		return reconcile.DiskState{}, fmt.Errorf("read last-known-good version: %w", err)
	}
	return reconcile.DiskState{
		ActiveConfigVersion:  activeVersion,
		LastKnownGoodVersion: lastKnownGoodVersion,
	}, nil
}

func markTerminalAttempt(st *state.State, version string, attemptStatus string, reconcileStatus string) {
	st.PendingConfigVersion = ""
	st.PendingApplyPhase = ""
	st.LastAttemptedConfigVersion = version
	st.LastAttemptStatus = attemptStatus
	st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
	st.LastReconcileStatus = reconcileStatus
}

func persistAndTryApplyResult(ctx context.Context, client enrollment.Client, stateDir string, st *state.State, result enrollment.ConfigApplyResult) error {
	if result.DeliveryID == "" {
		if err := state.Save(stateDir, *st); err != nil {
			return err
		}
		_ = client.ConfigApplyResult(ctx, st.NodeCredential, result)
		return nil
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode pending apply result: %w", err)
	}
	inboxStatus := state.InboxStatusRejected
	if result.Status == "succeeded" {
		inboxStatus = state.InboxStatusCompleted
	}
	if err := state.RecordDeliveryResult(st, result.DeliveryID, inboxStatus, string(payload), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("retain delivery result: %w", err)
	}
	st.PendingApplyResultJSON = string(payload)
	if err := state.Save(stateDir, *st); err != nil {
		return err
	}
	_ = deliverPendingApplyResult(ctx, client, stateDir, st)
	return nil
}

func deliverPendingApplyResult(ctx context.Context, client enrollment.Client, stateDir string, st *state.State) error {
	pending := st.PendingApplyResultJSON
	if pending == "" {
		return nil
	}
	result, err := decodePendingApplyResult(pending)
	if err != nil {
		return fmt.Errorf("decode pending apply result: %w", err)
	}
	if result.DeliveryID == "" {
		return errors.New("pending apply result has no delivery identity")
	}
	if err := validatePendingApplyResultRetainedDelivery(*st, result, pending); err != nil {
		return err
	}
	if err := client.ConfigApplyResult(ctx, st.NodeCredential, result); err != nil {
		return err
	}
	next := state.Clone(*st)
	next.PendingApplyResultJSON = ""
	if _, ok := state.FindDelivery(next, result.DeliveryID); ok {
		if err := state.AcknowledgeDelivery(&next, result.DeliveryID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("retain apply result acknowledgement: %w", err)
		}
	}
	if err := state.Save(stateDir, next); err != nil {
		return fmt.Errorf("persist apply result acknowledgement: %w", err)
	}
	*st = next
	return nil
}

func processResolverCacheInvalidation(ctx context.Context, client enrollment.Client, cfg config.Config, st *state.State) error {
	claim, err := client.ClaimResolverCacheInvalidation(ctx, st.NodeCredential)
	if errors.Is(err, enrollment.ErrNoResolverCacheInvalidation) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("claim resolver cache invalidation: %w", err)
	}
	request := resolvercache.Request{
		SchemaVersion:     resolvercache.SchemaVersion,
		Action:            claim.Invalidation.Action,
		ZoneName:          claim.Invalidation.ZoneName,
		OwnerName:         claim.Invalidation.OwnerName,
		RecordType:        claim.Invalidation.RecordType,
		ExpectedStateHash: claim.Invalidation.ExpectedStateHash,
		ExpectedSOASerial: claim.Invalidation.ExpectedSOASerial,
		NodeRoles:         append([]string(nil), cfg.Roles...),
	}
	response, executeErr := (resolvercache.Client{SocketPath: cfg.ResolverCacheBrokerSocketPath, Timeout: 2 * time.Second}).Execute(ctx, request)
	result := enrollment.ResolverCacheInvalidationResult{
		ClaimToken: claim.ClaimToken,
		Status:     "failed",
		ErrorCode:  "RESOLVER_CACHE_BROKER_UNAVAILABLE",
		StartedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if executeErr == nil {
		result.Status = response.Status
		result.ObservedStateHash = response.ObservedStateHash
		result.ObservedSOASerial = response.ObservedSOASerial
		result.RCode = response.RCode
		result.ErrorCode = response.ErrorCode
		result.StartedAt = response.StartedAt
		result.FinishedAt = response.FinishedAt
	}
	pending := pendingResolverCacheResult{TaskID: claim.TaskID, ClaimExpiresAt: claim.ClaimExpiresAt, Result: result}
	payload, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending resolver cache result: %w", err)
	}
	if len(payload) > state.MaxDeliveryResultBytes {
		return state.ErrDeliveryResultTooLarge
	}
	next := state.Clone(*st)
	next.PendingResolverCacheResultJSON = string(payload)
	if err := state.Save(cfg.StateDir, next); err != nil {
		return fmt.Errorf("persist pending resolver cache result: %w", err)
	}
	*st = next
	return deliverPendingResolverCacheResult(ctx, client, cfg.StateDir, st)
}

func deliverPendingResolverCacheResult(ctx context.Context, client enrollment.Client, stateDir string, st *state.State) error {
	pending, err := decodePendingResolverCacheResult(st.PendingResolverCacheResultJSON)
	if err != nil {
		return fmt.Errorf("decode pending resolver cache result: %w", err)
	}
	claimExpiresAt, err := time.Parse(time.RFC3339Nano, pending.ClaimExpiresAt)
	if err != nil || claimExpiresAt.UTC().Format(time.RFC3339Nano) != pending.ClaimExpiresAt {
		return errors.New("pending resolver cache result has invalid claim expiry")
	}
	if !claimExpiresAt.After(time.Now().UTC()) {
		next := state.Clone(*st)
		next.PendingResolverCacheResultJSON = ""
		if err := state.Save(stateDir, next); err != nil {
			return fmt.Errorf("discard expired resolver cache result: %w", err)
		}
		*st = next
		return nil
	}
	if err := client.ResolverCacheInvalidationResult(ctx, st.NodeCredential, pending.TaskID, pending.Result); err != nil {
		return err
	}
	next := state.Clone(*st)
	next.PendingResolverCacheResultJSON = ""
	if err := state.Save(stateDir, next); err != nil {
		return fmt.Errorf("persist resolver cache result acknowledgement: %w", err)
	}
	*st = next
	return nil
}

func decodePendingResolverCacheResult(raw string) (pendingResolverCacheResult, error) {
	if raw == "" || len(raw) > state.MaxDeliveryResultBytes {
		return pendingResolverCacheResult{}, errors.New("pending resolver cache result is empty or oversized")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var pending pendingResolverCacheResult
	if err := decoder.Decode(&pending); err != nil {
		return pendingResolverCacheResult{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return pendingResolverCacheResult{}, errors.New("pending resolver cache result contains trailing data")
	}
	if pending.TaskID == "" || pending.ClaimExpiresAt == "" || pending.Result.ClaimToken == "" {
		return pendingResolverCacheResult{}, errors.New("pending resolver cache result is incomplete")
	}
	return pending, nil
}

func decodePendingApplyResult(pending string) (enrollment.ConfigApplyResult, error) {
	if len(pending) > state.MaxDeliveryResultBytes {
		return enrollment.ConfigApplyResult{}, state.ErrDeliveryResultTooLarge
	}
	data := []byte(pending)
	if err := rejectDuplicatePendingApplyResultFields(data); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if fields == nil {
		return enrollment.ConfigApplyResult{}, errors.New("pending apply result is not a JSON object")
	}
	for field := range fields {
		if _, ok := allowedPendingApplyResultField(field); !ok {
			return enrollment.ConfigApplyResult{}, fmt.Errorf("pending apply result contains unsupported field %q", field)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var result enrollment.ConfigApplyResult
	if err := decoder.Decode(&result); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if err := validatePendingApplyResultIdentities(result); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if err := validatePendingApplyResultStatus(result.Status); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if err := validatePendingApplyResultMetadata(result); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if err := validatePendingApplyResultResultMetadata(result); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	if err := validatePendingApplyResultWriterEvidence(result); err != nil {
		return enrollment.ConfigApplyResult{}, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("pending apply result contains trailing JSON")
		}
		return enrollment.ConfigApplyResult{}, err
	}
	return result, nil
}

func validatePendingApplyResultRetainedDelivery(st state.State, result enrollment.ConfigApplyResult, pending string) error {
	entry, ok := state.FindDelivery(st, result.DeliveryID)
	if !ok {
		return fmt.Errorf("pending apply result deliveryId %q is not retained", result.DeliveryID)
	}
	if entry.AcknowledgedAt != "" {
		return fmt.Errorf("pending apply result deliveryId %q is already acknowledged", result.DeliveryID)
	}
	if entry.ConfigVersion != result.ConfigVersion {
		return fmt.Errorf("pending apply result configVersion %q does not match retained delivery configVersion %q", result.ConfigVersion, entry.ConfigVersion)
	}
	if entry.Status != state.InboxStatusCompleted && entry.Status != state.InboxStatusRejected {
		return fmt.Errorf("pending apply result deliveryId %q is not terminal in retained delivery inbox", result.DeliveryID)
	}
	if entry.ResultJSON == "" || entry.ResultJSON != pending {
		return fmt.Errorf("pending apply result does not match retained delivery result for deliveryId %q", result.DeliveryID)
	}
	if err := validatePendingApplyResultRetainedZoneFences(st, result); err != nil {
		return err
	}
	return nil
}

func validatePendingApplyResultRetainedZoneFences(st state.State, result enrollment.ConfigApplyResult) error {
	retained := make(map[string]state.ZoneDeliveryFenceHighWater)
	for zoneID, highWater := range st.ZoneDeliveryFenceHighWater {
		if highWater.DeliveryID == result.DeliveryID {
			retained[zoneID] = highWater
		}
	}
	if len(retained) == 0 {
		return nil
	}
	if result.Result == nil {
		if result.Status == "succeeded" {
			return fmt.Errorf("pending apply result for retained deliveryId %q must include zoneWriter evidence for retained zone fences", result.DeliveryID)
		}
		return nil
	}
	rawReport, ok := result.Result["zoneWriter"]
	if !ok {
		if result.Status == "succeeded" {
			return fmt.Errorf("pending apply result for retained deliveryId %q must include zoneWriter evidence for retained zone fences", result.DeliveryID)
		}
		return nil
	}
	report, ok := rawReport.(map[string]any)
	if !ok {
		return nil
	}
	status, _ := report["status"].(string)
	if status == "skipped" {
		return fmt.Errorf("pending apply result zoneWriter skipped but retained deliveryId %q has zone fences", result.DeliveryID)
	}
	results, _, err := pendingApplyResultZoneWriterResults(report)
	if err != nil {
		return err
	}
	if status == "succeeded" && len(results) != len(retained) {
		return fmt.Errorf("pending apply result zoneWriter reported %d zones but retained deliveryId %q has %d zone fences", len(results), result.DeliveryID, len(retained))
	}
	for index, raw := range results {
		writerResult, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("pending apply result zoneWriter.results[%d] must be an object", index)
		}
		zoneID, _ := writerResult["zoneId"].(string)
		highWater, ok := retained[zoneID]
		if !ok {
			return fmt.Errorf("pending apply result zoneWriter.results[%d].zoneId %q is not bound to retained deliveryId %q", index, zoneID, result.DeliveryID)
		}
		if zoneName, _ := writerResult["zoneName"].(string); zoneName != highWater.ZoneName {
			return fmt.Errorf("pending apply result zoneWriter.results[%d].zoneName %q does not match retained delivery zone %q", index, zoneName, highWater.ZoneName)
		}
		desiredHash, _ := writerResult["desiredStateHash"].(string)
		observedHash, _ := writerResult["observedStateHash"].(string)
		if desiredHash != highWater.DesiredZoneHash || observedHash != highWater.DesiredZoneHash {
			return fmt.Errorf("pending apply result zoneWriter.results[%d] hashes do not match retained delivery zone hash", index)
		}
	}
	return nil
}

func validatePendingApplyResultStatus(status string) error {
	switch status {
	case "succeeded", "failed":
		return nil
	default:
		return fmt.Errorf("pending apply result status %q is invalid", status)
	}
}

func validatePendingApplyResultIdentities(result enrollment.ConfigApplyResult) error {
	if result.DeliveryID != "" && !validPendingApplyResultIdentity(result.DeliveryID, 128) {
		return fmt.Errorf("pending apply result deliveryId %q is invalid", result.DeliveryID)
	}
	if result.DeliveryClaimToken != "" && !validPendingApplyResultIdentity(result.DeliveryClaimToken, 128) {
		return fmt.Errorf("pending apply result deliveryClaimToken %q is invalid", result.DeliveryClaimToken)
	}
	if result.ConfigVersion != "" && !validPendingApplyResultConfigVersion(result.ConfigVersion) {
		return fmt.Errorf("pending apply result configVersion %q is invalid", result.ConfigVersion)
	}
	return nil
}

func validPendingApplyResultIdentity(value string, maxRunes int) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value == "" || value != strings.TrimSpace(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validPendingApplyResultConfigVersion(value string) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		len(value) <= 256 &&
		value != "." &&
		value != ".." &&
		!strings.ContainsAny(value, `/\`) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validatePendingApplyResultMetadata(result enrollment.ConfigApplyResult) error {
	if !validPendingApplyResultStatusField(result.SignatureStatus, "verified", "failed", "not_required") {
		return fmt.Errorf("pending apply result signatureStatus %q is invalid", result.SignatureStatus)
	}
	if !validPendingApplyResultStatusField(result.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run") {
		return fmt.Errorf("pending apply result healthGateStatus %q is invalid", result.HealthGateStatus)
	}
	if !validPendingApplyResultStatusField(result.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run") {
		return fmt.Errorf("pending apply result serviceReloadStatus %q is invalid", result.ServiceReloadStatus)
	}
	if !validPendingApplyResultStatusField(result.RollbackStatus, "succeeded", "failed") {
		return fmt.Errorf("pending apply result rollbackStatus %q is invalid", result.RollbackStatus)
	}
	if !validPendingApplyResultStatusField(result.ValidationStatus, "passed", "failed", "skipped") {
		return fmt.Errorf("pending apply result validationStatus %q is invalid", result.ValidationStatus)
	}
	if !validPendingApplyResultStatusField(result.DNSProbeStatus, "passed", "failed", "skipped", "not_run") {
		return fmt.Errorf("pending apply result dnsProbeStatus %q is invalid", result.DNSProbeStatus)
	}
	if !validPendingApplyResultCertFingerprint(result.CertFingerprint) {
		return fmt.Errorf("pending apply result certFingerprint %q is invalid", result.CertFingerprint)
	}
	startedAt, hasStartedAt := parsePendingApplyResultTimestamp(result.StartedAt)
	finishedAt, hasFinishedAt := parsePendingApplyResultTimestamp(result.FinishedAt)
	if result.StartedAt != "" && !hasStartedAt {
		return fmt.Errorf("pending apply result startedAt %q is invalid", result.StartedAt)
	}
	if result.FinishedAt != "" && !hasFinishedAt {
		return fmt.Errorf("pending apply result finishedAt %q is invalid", result.FinishedAt)
	}
	if hasStartedAt && hasFinishedAt && finishedAt.Before(startedAt) {
		return fmt.Errorf("pending apply result finishedAt %q precedes startedAt %q", result.FinishedAt, result.StartedAt)
	}
	return nil
}

func validatePendingApplyResultResultMetadata(result enrollment.ConfigApplyResult) error {
	if result.Result == nil {
		return nil
	}
	for key := range result.Result {
		if !validPendingApplyResultResultKey(key) {
			return fmt.Errorf("pending apply result result.%s is unsupported", key)
		}
		if !validPendingApplyResultResultValue(key, result.Result[key]) {
			return fmt.Errorf("pending apply result result.%s has unsupported type", key)
		}
	}
	rawDryRun, ok := result.Result["dryRun"]
	if !ok {
		return nil
	}
	dryRun, ok := rawDryRun.(bool)
	if !ok {
		return errors.New("pending apply result dryRun evidence must be a boolean")
	}
	if dryRun && result.Status != "succeeded" {
		return errors.New("pending apply result dryRun evidence must use succeeded Manager status")
	}
	return nil
}

func validPendingApplyResultResultKey(key string) bool {
	switch key {
	case "message",
		"error",
		"reason",
		"noop",
		"recovered",
		"recoveryStatus",
		"leased",
		"dryRun",
		"manifestChecksum",
		"validation",
		"serviceValidation",
		"servicePlan",
		"serviceActions",
		"rollbackServiceActions",
		"dnsProbes",
		"dnsProbeConfig",
		"serviceReload",
		"rollbackServiceReload",
		"healthGate",
		"rollback",
		"zoneWriter":
		return true
	default:
		return false
	}
}

func validPendingApplyResultResultValue(key string, value any) bool {
	switch key {
	case "message", "error", "reason", "recoveryStatus", "manifestChecksum", "dnsProbeConfig", "serviceReload", "rollbackServiceReload", "healthGate", "rollback":
		_, ok := value.(string)
		return ok
	case "noop", "recovered", "leased", "dryRun":
		_, ok := value.(bool)
		return ok
	case "validation", "servicePlan":
		_, ok := value.(map[string]any)
		return ok
	case "serviceValidation", "serviceActions", "rollbackServiceActions", "dnsProbes":
		return pendingApplyResultObjectArray(value)
	case "zoneWriter":
		_, ok := value.(map[string]any)
		return ok
	default:
		return false
	}
}

func pendingApplyResultObjectArray(value any) bool {
	if value == nil {
		return true
	}
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(map[string]any); !ok {
			return false
		}
	}
	return true
}

func validPendingApplyResultStatusField(value string, allowed ...string) bool {
	if value == "" {
		return true
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validPendingApplyResultCertFingerprint(value string) bool {
	if value == "" {
		return true
	}
	if len(value) != sha256.Size*2 || value != strings.TrimSpace(value) || strings.ToUpper(value) != value {
		return false
	}
	if _, err := hex.DecodeString(value); err != nil {
		return false
	}
	return true
}

func parsePendingApplyResultTimestamp(value string) (time.Time, bool) {
	if value == "" || value != strings.TrimSpace(value) {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, false
	}
	return parsed, true
}

func validatePendingApplyResultWriterEvidence(applyResult enrollment.ConfigApplyResult) error {
	if applyResult.Result == nil {
		return nil
	}
	value, ok := applyResult.Result["zoneWriter"]
	if !ok {
		return nil
	}
	report, ok := value.(map[string]any)
	if !ok {
		return errors.New("pending apply result zoneWriter evidence must be an object")
	}
	for key := range report {
		switch key {
		case "status", "results", "partial", "error":
		default:
			return fmt.Errorf("pending apply result zoneWriter.%s is unsupported", key)
		}
	}
	rawStatus, ok := report["status"]
	if !ok {
		return errors.New("pending apply result zoneWriter.status is required")
	}
	status, ok := rawStatus.(string)
	if !ok {
		return errors.New("pending apply result zoneWriter.status must be a string")
	}
	switch status {
	case "skipped", "succeeded", "failed":
	default:
		return fmt.Errorf("pending apply result zoneWriter.status %q is invalid", status)
	}
	if applyResult.Status == "succeeded" && status == "failed" {
		return errors.New("pending apply result succeeded status cannot contain failed zoneWriter evidence")
	}
	results, hasResults, err := pendingApplyResultZoneWriterResults(report)
	if err != nil {
		return err
	}
	if status == "skipped" && len(results) != 0 {
		return errors.New("pending apply result skipped zoneWriter evidence must not include results")
	}
	if status == "succeeded" && (!hasResults || len(results) == 0) {
		return errors.New("pending apply result succeeded zoneWriter evidence must include results")
	}
	partial, hasPartial, err := pendingApplyResultZoneWriterPartial(report)
	if err != nil {
		return err
	}
	if hasPartial && status != "failed" {
		return errors.New("pending apply result zoneWriter.partial is only valid for failed status")
	}
	if partial && len(results) == 0 {
		return errors.New("pending apply result partial zoneWriter evidence must retain results")
	}
	if !partial && status == "failed" && len(results) > 0 {
		return errors.New("pending apply result failed zoneWriter evidence with results must be partial")
	}
	if err := pendingApplyResultZoneWriterError(report, status); err != nil {
		return err
	}
	return nil
}

func pendingApplyResultZoneWriterResults(report map[string]any) ([]any, bool, error) {
	value, ok := report["results"]
	if !ok {
		return nil, false, nil
	}
	results, ok := value.([]any)
	if !ok {
		return nil, true, errors.New("pending apply result zoneWriter.results must be an array")
	}
	seenZoneIDs := make(map[string]struct{}, len(results))
	seenZoneNames := make(map[string]struct{}, len(results))
	for index, value := range results {
		result, ok := value.(map[string]any)
		if !ok {
			return nil, true, fmt.Errorf("pending apply result zoneWriter.results[%d] must be an object", index)
		}
		if err := validatePendingApplyResultZoneWriterResult(index, result); err != nil {
			return nil, true, err
		}
		zoneID := result["zoneId"].(string)
		zoneName := result["zoneName"].(string)
		if _, exists := seenZoneIDs[zoneID]; exists {
			return nil, true, fmt.Errorf("pending apply result zoneWriter.results[%d].zoneId repeats a zone identity", index)
		}
		if _, exists := seenZoneNames[zoneName]; exists {
			return nil, true, fmt.Errorf("pending apply result zoneWriter.results[%d].zoneName repeats a zone identity", index)
		}
		seenZoneIDs[zoneID] = struct{}{}
		seenZoneNames[zoneName] = struct{}{}
	}
	return results, true, nil
}

func validatePendingApplyResultZoneWriterResult(index int, result map[string]any) error {
	fieldPrefix := fmt.Sprintf("pending apply result zoneWriter.results[%d]", index)
	for key := range result {
		switch key {
		case "zoneId", "zoneName", "applied", "idempotent", "desiredStateHash", "observedStateHash", "observedSoaSerial":
		default:
			return fmt.Errorf("%s.%s is unsupported", fieldPrefix, key)
		}
	}
	zoneID, ok := result["zoneId"].(string)
	if !ok || !validPendingApplyResultIdentity(zoneID, 128) {
		return fmt.Errorf("%s.zoneId is invalid", fieldPrefix)
	}
	zoneName, ok := result["zoneName"].(string)
	if !ok || !validPendingApplyResultCanonicalZoneName(zoneName) {
		return fmt.Errorf("%s.zoneName is invalid", fieldPrefix)
	}
	applied, ok := result["applied"].(bool)
	if !ok {
		return fmt.Errorf("%s.applied must be a boolean", fieldPrefix)
	}
	if !applied {
		return fmt.Errorf("%s.applied must report an applied change", fieldPrefix)
	}
	if idempotent, ok := result["idempotent"]; ok {
		if _, ok := idempotent.(bool); !ok {
			return fmt.Errorf("%s.idempotent must be a boolean", fieldPrefix)
		}
	}
	desiredHash, ok := result["desiredStateHash"].(string)
	if !ok || !validPendingApplyResultLowerSHA256(desiredHash) {
		return fmt.Errorf("%s.desiredStateHash is invalid", fieldPrefix)
	}
	observedHash, ok := result["observedStateHash"].(string)
	if !ok || !validPendingApplyResultLowerSHA256(observedHash) {
		return fmt.Errorf("%s.observedStateHash is invalid", fieldPrefix)
	}
	if observedHash != desiredHash {
		return fmt.Errorf("%s.observedStateHash must match desiredStateHash", fieldPrefix)
	}
	serial, ok := result["observedSoaSerial"]
	if !ok {
		return fmt.Errorf("%s.observedSoaSerial is required", fieldPrefix)
	}
	number, ok := serial.(json.Number)
	if !ok {
		return fmt.Errorf("%s.observedSoaSerial is not an exact JSON number", fieldPrefix)
	}
	if _, ok := parsePendingApplyResultPositiveUint32(number.String()); !ok {
		return fmt.Errorf("%s.observedSoaSerial is not a plain positive uint32 integer", fieldPrefix)
	}
	return nil
}

func pendingApplyResultZoneWriterPartial(report map[string]any) (bool, bool, error) {
	value, ok := report["partial"]
	if !ok {
		return false, false, nil
	}
	partial, ok := value.(bool)
	if !ok {
		return false, true, errors.New("pending apply result zoneWriter.partial must be a boolean")
	}
	return partial, true, nil
}

func pendingApplyResultZoneWriterError(report map[string]any, status string) error {
	value, ok := report["error"]
	if !ok {
		if status == "failed" {
			return errors.New("pending apply result failed zoneWriter evidence must include an error summary")
		}
		return nil
	}
	message, ok := value.(string)
	if !ok {
		return errors.New("pending apply result zoneWriter.error must be a string")
	}
	if status != "failed" {
		return errors.New("pending apply result zoneWriter.error is only valid for failed status")
	}
	if message == "" || message != strings.TrimSpace(message) || len(message) > maxWriterApplyErrorBytes || strings.ContainsFunc(message, unicode.IsControl) {
		return errors.New("pending apply result zoneWriter.error is invalid")
	}
	return nil
}

func validPendingApplyResultCanonicalZoneName(value string) bool {
	if value == "." || value == "" || value != strings.TrimSpace(value) || value != strings.ToLower(value) ||
		len(value) > 253 || !strings.HasSuffix(value, ".") || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) ||
		strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func validPendingApplyResultLowerSHA256(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	if _, err := hex.DecodeString(value); err != nil {
		return false
	}
	return true
}

func parsePendingApplyResultPositiveUint32(value string) (uint32, bool) {
	if value == "" {
		return 0, false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed == 0 {
		return 0, false
	}
	return uint32(parsed), true
}

func allowedPendingApplyResultField(field string) (struct{}, bool) {
	switch field {
	case "deliveryId", "deliveryClaimToken", "configVersion", "status", "result", "signatureStatus", "healthGateStatus",
		"serviceReloadStatus", "rollbackStatus", "validationStatus", "dnsProbeStatus", "certFingerprint", "startedAt", "finishedAt":
		return struct{}{}, true
	default:
		return struct{}{}, false
	}
}

func rejectDuplicatePendingApplyResultFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := rejectDuplicatePendingApplyResultValue(decoder); err != nil {
		return fmt.Errorf("pending apply result contains duplicate or invalid JSON fields: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("pending apply result contains trailing JSON")
		}
		return err
	}
	return nil
}

func rejectDuplicatePendingApplyResultValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("pending apply result object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicatePendingApplyResultValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("pending apply result object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicatePendingApplyResultValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("pending apply result array is invalid")
		}
	default:
		return errors.New("pending apply result delimiter is invalid")
	}
	return nil
}

func retainDesiredDelivery(stateDir string, st *state.State, desired enrollment.DesiredState) (bool, error) {
	payloadHash, err := desiredStateContentHash(desired)
	if err != nil {
		return false, fmt.Errorf("hash desired state: %w", err)
	}
	receivedAt := time.Now().UTC().Format(time.RFC3339Nano)
	duplicate, err := state.ReceiveDeliveryWithZoneFences(st, desired.Nonce, desired.Generation, desired.ConfigVersion, payloadHash, receivedAt, stateZoneDeliveryFences(desired.ZoneDeliveryFences))
	if err != nil {
		return false, err
	}
	if duplicate {
		return true, nil
	}
	if err := state.Save(stateDir, *st); err != nil {
		return false, fmt.Errorf("persist delivery receipt: %w", err)
	}
	return false, nil
}

func stateZoneDeliveryFences(input []enrollment.ZoneDeliveryFence) []state.ZoneDeliveryFence {
	if len(input) == 0 {
		return nil
	}
	out := make([]state.ZoneDeliveryFence, len(input))
	for index, fence := range input {
		out[index] = state.ZoneDeliveryFence{
			ZoneID: fence.ZoneID, ZoneName: fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration, DesiredZoneHash: fence.DesiredZoneHash,
			ZoneEpoch: fence.ZoneEpoch, RecoveryEpoch: fence.RecoveryEpoch,
			FencingToken: fence.FencingToken, NotBefore: fence.NotBefore, ExpiresAt: fence.ExpiresAt,
		}
	}
	return out
}

func desiredStateContentHash(desired enrollment.DesiredState) (string, error) {
	draft := desired
	draft.PayloadHash = ""
	draft.Signature = nil
	canonical, err := agentsigning.CanonicalJSON(draft)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return fmt.Sprintf("sha256:%x", sum), nil
}

func deliveryNeedsTerminalResult(st state.State, deliveryID string) bool {
	if deliveryID == "" {
		return false
	}
	entry, ok := state.FindDelivery(st, deliveryID)
	return ok && (entry.Status == state.InboxStatusReceived || entry.Status == state.InboxStatusApplying)
}

func healthGateAccepts(status string) bool {
	return status == "passed" || status == "disabled"
}

func cmdRender(cfg config.Config) error {
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return err
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure Manager client: %w", err)
	}
	desired, err := client.DesiredState(context.Background(), st.NodeCredential)
	if err != nil {
		return err
	}
	manifest, err := renderer.WriteStaged(cfg.StateDir, renderer.InputFromDesired(desired))
	if err != nil {
		return err
	}
	writeJSON(manifest)
	return nil
}

func cmdApply(cfg config.Config, version string) error {
	if _, err := exactStateDir(cfg.StateDir); err != nil {
		return err
	}
	if err := validateCommandProductionPosture(cfg); err != nil {
		return err
	}
	if version == "" {
		st, _ := state.Load(cfg.StateDir)
		version = st.ActiveConfigVersion
	}
	if version == "" {
		return fmt.Errorf("config version is required")
	}
	validation := agentapply.ValidateStaged(cfg.StateDir, version, cfg.Roles, cfg.EnableConfigValidation)
	controller := serviceController(cfg)
	services := service.ServicesForRoles(cfg.Roles)
	serviceValidation := runServiceValidation(cfg, controller, services)
	probeConfigurationErr := validateRequiredDNSProbeConfiguration(cfg)
	if validation.Status == "failed" || hasFailedServiceResult(serviceValidation) || probeConfigurationErr != nil {
		probeConfigurationStatus := "not_run"
		if probeConfigurationErr != nil {
			probeConfigurationStatus = "failed"
		}
		writeJSON(map[string]any{
			"status":            "failed",
			"validation":        validation,
			"serviceValidation": serviceValidation,
			"dnsProbeConfig":    probeConfigurationStatus,
			"healthGate":        "failed",
		})
		if err := validation.Err(); err != nil {
			return err
		}
		if hasFailedServiceResult(serviceValidation) {
			return fmt.Errorf("service validation failed")
		}
		return probeConfigurationErr
	}
	result, err := agentapply.PromoteStaged(cfg.StateDir, version, cfg.AllowApply)
	var serviceActions []service.Result
	var probeResults []dnsprobe.Result
	if result.Status == "succeeded" {
		serviceActions = runServiceActions(cfg, controller, services)
		probeResults = runConfiguredDNSProbes(cfg)
	}
	healthGateStatus := runHealthGateV2(cfg, enrollment.DesiredState{ConfigVersion: version}, result, validation, serviceValidation, serviceActions, probeResults)
	if err == nil && result.Status == "succeeded" && !healthGateAccepts(healthGateStatus) {
		if cfg.AutoRollbackOnHealthFailure && cfg.AllowRollback {
			_, _, _ = rollbackAfterHealthFailure(context.Background(), cfg, controller, services)
		}
		err = fmt.Errorf("agent apply failed healthGate=%s", healthGateStatus)
	}
	if err == nil && result.Status == "succeeded" && healthGateAccepts(healthGateStatus) {
		if markErr := agentapply.MarkLastKnownGood(cfg.StateDir, version); markErr != nil {
			writeJSON(map[string]any{"status": "failed", "error": markErr.Error(), "healthGate": healthGateStatus})
			return markErr
		}
		st, _ := state.Load(cfg.StateDir)
		st.ActiveConfigVersion = version
		st.LastKnownGoodVersion = version
		_ = state.Save(cfg.StateDir, st)
	}
	writeJSON(map[string]any{
		"apply":             result,
		"validation":        validation,
		"serviceValidation": serviceValidation,
		"serviceActions":    serviceActions,
		"dnsProbes":         probeResults,
		"healthGate":        healthGateStatus,
	})
	return err
}

func cmdRollback(cfg config.Config) error {
	if !cfg.AllowRollback {
		err := fmt.Errorf("rollback disabled by configuration")
		writeJSON(map[string]any{
			"status":  "failed",
			"message": err.Error(),
		})
		return err
	}
	if _, err := exactStateDir(cfg.StateDir); err != nil {
		return err
	}
	if err := validateCommandProductionPosture(cfg); err != nil {
		return err
	}
	rollbackFromVersion, err := agentapply.ActiveConfigVersion(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("inspect active configuration before rollback: %w", err)
	}
	controller := serviceController(cfg)
	services := service.ServicesForRoles(cfg.Roles)
	result, recoveryStatus, serviceActions := rollbackAfterHealthFailure(context.Background(), cfg, controller, services)
	if result.Status == "succeeded" {
		if err := persistRollbackRecoveredState(cfg.StateDir, result.ConfigVersion, rollbackFromVersion); err != nil {
			return err
		}
	} else if result.Message == "previous config is not available" {
		recovered, version, err := recoverAlreadyRolledBackState(cfg.StateDir)
		if err != nil {
			return err
		}
		if recovered {
			result.Status = "succeeded"
			result.ConfigVersion = version
			result.Message = "active configuration was already restored; unresolved retained deliveries were rejected"
			result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
			recoveryStatus = result.Status
		}
	}
	if len(serviceActions) > 0 {
		writeJSON(map[string]any{
			"rollback":       result,
			"serviceActions": serviceActions,
			"recoveryStatus": recoveryStatus,
		})
	} else {
		writeJSON(result)
	}
	if recoveryStatus == "failed" {
		if result.Message != "" {
			return fmt.Errorf("agent rollback failed: %s", result.Message)
		}
		return fmt.Errorf("agent rollback failed")
	}
	return nil
}

func persistRollbackRecoveredState(stateDir string, version string, rollbackFromVersion string) error {
	st, _ := state.Load(stateDir)
	st.ActiveConfigVersion = version
	st.LastKnownGoodVersion = version
	st.PendingConfigVersion = ""
	st.PendingApplyPhase = ""
	if rollbackFromVersion == "" {
		rollbackFromVersion = version
	}
	st.LastAttemptedConfigVersion = rollbackFromVersion
	st.LastAttemptStatus = state.AttemptStatusRecovered
	st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
	st.LastReconcileStatus = state.ReconcileStatusRecoverComplete
	if err := rejectUnresolvedDeliveriesAfterRollback(&st, st.LastReconcileAt); err != nil {
		return err
	}
	if err := state.Save(stateDir, st); err != nil {
		return fmt.Errorf("persist rollback state: %w", err)
	}
	return nil
}

func recoverAlreadyRolledBackState(stateDir string) (bool, string, error) {
	st, err := state.Load(stateDir)
	if err != nil {
		return false, "", fmt.Errorf("load rollback state: %w", err)
	}
	if st.ActiveConfigVersion == "" || st.ActiveConfigVersion != st.LastKnownGoodVersion || st.PendingConfigVersion != "" || st.PendingApplyPhase != "" {
		return false, "", nil
	}
	hasOpenDelivery := false
	for _, delivery := range st.DeliveryInbox {
		if delivery.Status == state.InboxStatusReceived || delivery.Status == state.InboxStatusApplying {
			hasOpenDelivery = true
			break
		}
	}
	if !hasOpenDelivery {
		return false, "", nil
	}
	st.LastAttemptStatus = state.AttemptStatusRecovered
	st.LastReconcileAt = time.Now().UTC().Format(time.RFC3339Nano)
	st.LastReconcileStatus = state.ReconcileStatusRecoverComplete
	if err := rejectUnresolvedDeliveriesAfterRollback(&st, st.LastReconcileAt); err != nil {
		return false, "", err
	}
	if err := state.Save(stateDir, st); err != nil {
		return false, "", fmt.Errorf("persist already rolled-back state: %w", err)
	}
	return true, st.ActiveConfigVersion, nil
}

func rejectUnresolvedDeliveriesAfterRollback(st *state.State, timestamp string) error {
	for _, delivery := range st.DeliveryInbox {
		if delivery.Status != state.InboxStatusReceived && delivery.Status != state.InboxStatusApplying {
			continue
		}
		resultJSON, err := json.Marshal(map[string]any{
			"status":        "failed",
			"configVersion": delivery.ConfigVersion,
			"message":       "manual rollback rejected unresolved retained delivery",
		})
		if err != nil {
			return fmt.Errorf("encode rollback delivery result: %w", err)
		}
		if err := state.RecordDeliveryResult(st, delivery.DeliveryID, state.InboxStatusRejected, string(resultJSON), timestamp); err != nil {
			return fmt.Errorf("record rollback delivery result: %w", err)
		}
	}
	return nil
}

func cmdCertInfo(cfg config.Config) error {
	paths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return err
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		return err
	}
	info, err := mtls.Info(certPath)
	if err != nil {
		return err
	}
	writeJSON(info)
	return nil
}

func recoverPendingCertificateRotation(cfg config.Config) error {
	paths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return err
	}
	_, err = mtls.RecoverPendingRotation(paths)
	if err != nil {
		return fmt.Errorf("recover pending certificate rotation: %w", err)
	}
	return nil
}

func cmdCertRenew(cfg config.Config) error {
	info, err := renewAgentCertificate(context.Background(), cfg)
	if err != nil {
		return err
	}
	writeJSON(map[string]any{
		"status":                 "renewed",
		"certificateFingerprint": info.Fingerprint,
		"certificateExpiresAt":   info.NotAfter,
	})
	return nil
}

func cmdCredentialRotate(cfg config.Config) error {
	st, err := rotateAgentCredential(context.Background(), cfg, true)
	if err != nil {
		return err
	}
	writeJSON(map[string]any{
		"status":              "rotated",
		"nodeId":              st.NodeID,
		"credentialPrefix":    st.CredentialPrefix,
		"credentialExpiresAt": st.CredentialExpiresAt,
		"statePath":           state.Path(cfg.StateDir),
	})
	return nil
}

func renewAgentCertificate(ctx context.Context, cfg config.Config) (mtls.CertificateInfo, error) {
	agentStateMu.Lock()
	defer agentStateMu.Unlock()
	st, err := loadStateWithConfigCredential(cfg)
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	certPaths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	previousCertPEM, previousCAPEM, err := mtls.ReadCertificateMaterial(certPaths)
	if err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("read current certificate material before renewal: %w", err)
	}
	previousKeyPEM := []byte(nil)
	if cfg.CertificateKeyRotationEnabled {
		previousKeyPEM, err = mtls.ReadPrivateKeyMaterial(certPaths)
		if err != nil {
			return mtls.CertificateInfo{}, fmt.Errorf("read current private key before renewal: %w", err)
		}
	}
	var csrPEM string
	var replacementKeyPEM []byte
	if cfg.CertificateKeyRotationEnabled {
		csrPEM, replacementKeyPEM, err = mtls.GenerateKeyAndCSR(cfg.Hostname, []string{cfg.Hostname}, nil)
	} else {
		csrPEM, err = mtls.EnsureKeyAndCSR(certPaths, cfg.Hostname, []string{cfg.Hostname}, nil)
	}
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("configure Manager client: %w", err)
	}
	result, err := client.RenewCertificate(ctx, st.NodeCredential, enrollment.CertificateRenewRequest{CSRPem: csrPEM})
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	if err := mtls.ValidateNodeCertificateIdentity(result.NodeCertificate, cfg.Hostname); err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("validate renewed node certificate identity: %w", err)
	}
	renewedInfo, err := mtls.CertificateInfoFromPEM(result.NodeCertificate)
	if err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("read renewed certificate metadata: %w", err)
	}
	if err := validateCertificateResultMetadata(result.CertificateFingerprint, result.CertificateExpiresAt, renewedInfo); err != nil {
		return mtls.CertificateInfo{}, err
	}
	if err := mtls.StoreCertificatesWithKey(certPaths, result.NodeCertificate, result.CACertificate, replacementKeyPEM); err != nil {
		return mtls.CertificateInfo{}, err
	}
	restorePrevious := func(cause error) error {
		restoreErr := restorePreviousCertificateIdentity(
			certPaths,
			string(previousCertPEM),
			string(previousCAPEM),
			previousKeyPEM,
			cfg.CertificateKeyRotationEnabled,
		)
		if restoreErr != nil {
			return errors.Join(cause, fmt.Errorf("restore previous node identity: %w", restoreErr))
		}
		return fmt.Errorf("%w; restored previous node identity", cause)
	}
	if err := verifyRenewedIdentity(ctx, cfg, st); err != nil {
		return mtls.CertificateInfo{}, restorePrevious(fmt.Errorf("verify renewed Manager connection: %w", err))
	}
	certPath, err := mtls.CertificatePath(certPaths)
	if err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("resolve renewed node certificate: %w", err)
	}
	info, err := mtls.Info(certPath)
	if err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("read renewed node certificate: %w", err)
	}
	st.CertFingerprint = info.Fingerprint
	st.CertExpiresAt = info.NotAfter
	if err := state.Save(cfg.StateDir, st); err != nil {
		return mtls.CertificateInfo{}, fmt.Errorf("persist renewed certificate metadata: %w; renewed node identity remains active", err)
	}
	return info, nil
}

func validateCertificateResultMetadata(fingerprint string, expiresAt string, info mtls.CertificateInfo) error {
	if fingerprint == "" {
		return errors.New("certificate metadata fingerprint is missing")
	}
	if expiresAt == "" {
		return errors.New("certificate metadata expiry is missing")
	}
	if fingerprint != info.Fingerprint {
		return errors.New("certificate metadata fingerprint does not match certificate")
	}
	if expiresAt != info.NotAfter {
		return errors.New("certificate metadata expiry does not match certificate")
	}
	return nil
}

// restorePreviousCertificateIdentity restores the complete certificate set
// that was active before renewal. When key rotation is enabled, restoring only
// the old certificate would pair it with the newly activated private key and
// leave the Agent unusable after a failed reconnect or metadata commit.
func restorePreviousCertificateIdentity(paths mtls.ConfigPaths, certificatePEM, caPEM string, keyPEM []byte, keyRotated bool) error {
	if keyRotated {
		if len(keyPEM) == 0 {
			return errors.New("previous node private key is unavailable")
		}
		return mtls.StoreCertificatesWithKey(paths, certificatePEM, caPEM, keyPEM)
	}
	return mtls.StoreCertificates(paths, certificatePEM, caPEM)
}

// verifyRenewedIdentity performs a bounded authenticated request with the
// newly activated identity before the Agent records it as current. HTTP and
// bearer-only lab modes intentionally skip this probe because they do not
// establish a client-certificate trust boundary.
func verifyRenewedIdentity(ctx context.Context, cfg config.Config, st state.State) error {
	mode, err := exactAgentAuthMode(cfg.AuthMode)
	if err != nil {
		return err
	}
	if !isHTTPSManagerURL(cfg.ManagerURL) || mode == "bearer" {
		return nil
	}
	if mode != "mtls" && mode != "auto" {
		return fmt.Errorf("cannot verify renewed identity with auth mode %q", cfg.AuthMode)
	}
	client, err := operationalClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure Manager client with renewed identity: %w", err)
	}
	probeState := st
	info, err := certInfoIfAvailable(cfg)
	if err != nil {
		return fmt.Errorf("read renewed identity for reconnect probe: %w", err)
	}
	probeState.CertFingerprint = info.Fingerprint
	probeState.CertExpiresAt = info.NotAfter
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := client.Heartbeat(probeCtx, probeState.NodeCredential, newHeartbeat(cfg, probeState, nil, nil, nil, "skipped", "skipped", "skipped", "skipped")); err != nil {
		return fmt.Errorf("authenticated heartbeat rejected renewed identity: %w", err)
	}
	return nil
}

func cmdMetrics(cfg config.Config) {
	st, _ := state.Load(cfg.StateDir)
	if cfg.NodeID != "" && cfg.NodeID != "unregistered" {
		st.NodeID = cfg.NodeID
	}
	fmt.Print(diagnostics.Metrics(cfg, st))
}

func cmdDiagnostics(cfg config.Config) {
	st, _ := state.Load(cfg.StateDir)
	if cfg.NodeID != "" && cfg.NodeID != "unregistered" {
		st.NodeID = cfg.NodeID
	}
	writeJSON(diagnostics.Snapshot(cfg, st, buildVersion))
}

func loadStateWithConfigCredential(cfg config.Config) (state.State, error) {
	if _, err := exactStateDir(cfg.StateDir); err != nil {
		return state.State{}, err
	}
	if err := validateCommandProductionPosture(cfg); err != nil {
		return state.State{}, err
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		return state.State{}, err
	}
	credential, hasCredential, err := configuredNodeCredential(cfg.NodeCredential)
	if err != nil {
		return state.State{}, err
	}
	credentialFile, hasCredentialFile, err := configuredNodeCredentialFile(cfg.NodeCredentialFile)
	if err != nil {
		return state.State{}, err
	}
	if hasCredential && hasCredentialFile {
		return state.State{}, errors.New("nodeCredential and nodeCredentialFile are mutually exclusive")
	}
	if hasCredential {
		st.NodeCredential = credential
	}
	if hasCredentialFile {
		credential, err := readNodeCredentialFile(credentialFile)
		if err != nil {
			return state.State{}, fmt.Errorf("read node credential file: %w", err)
		}
		st.NodeCredential = credential
	}
	if cfg.NodeID != "" && cfg.NodeID != "unregistered" {
		st.NodeID = cfg.NodeID
	}
	if st.NodeCredential == "" {
		return state.State{}, fmt.Errorf("node credential is not available; enroll first")
	}
	return st, nil
}

func sendHeartbeat(ctx context.Context, client enrollment.Client, cfg config.Config, st state.State, serviceHealth []enrollment.ServiceHealth, warnings []string, errors []string, signatureStatus string, healthGateStatus string, reloadStatus string, rollbackStatus string) error {
	if info, err := certInfoIfAvailable(cfg); err == nil {
		st.CertFingerprint = info.Fingerprint
		st.CertExpiresAt = info.NotAfter
	}
	if serviceHealth == nil {
		serviceHealth = []enrollment.ServiceHealth{
			{Service: "powerdns-auth", Status: "not_reloaded", Detail: "service reload disabled by default", CheckedAt: time.Now().UTC().Format(time.RFC3339Nano)},
			{Service: "unbound", Status: "not_reloaded", Detail: "service reload disabled by default", CheckedAt: time.Now().UTC().Format(time.RFC3339Nano)},
			{Service: "dnsdist", Status: "not_reloaded", Detail: "service reload disabled by default", CheckedAt: time.Now().UTC().Format(time.RFC3339Nano)},
		}
	}
	return client.Heartbeat(ctx, st.NodeCredential, newHeartbeat(cfg, st, serviceHealth, warnings, errors, signatureStatus, healthGateStatus, reloadStatus, rollbackStatus))
}

func newHeartbeat(cfg config.Config, st state.State, serviceHealth []enrollment.ServiceHealth, warnings []string, errors []string, signatureStatus string, healthGateStatus string, reloadStatus string, rollbackStatus string) enrollment.Heartbeat {
	return enrollment.Heartbeat{
		NodeID:               st.NodeID,
		Hostname:             cfg.Hostname,
		Roles:                cfg.Roles,
		Capabilities:         agentCapabilities(cfg),
		AgentVersion:         buildVersion,
		ActiveConfigVersion:  st.ActiveConfigVersion,
		LastKnownGoodVersion: st.LastKnownGoodVersion,
		ServiceHealth:        serviceHealth,
		CurrentTime:          time.Now().UTC().Format(time.RFC3339Nano),
		Warnings:             warnings,
		Errors:               errors,
		CertFingerprint:      st.CertFingerprint,
		CertExpiresAt:        st.CertExpiresAt,
		SignatureStatus:      signatureStatus,
		HealthGateStatus:     healthGateStatus,
		ServiceReloadStatus:  reloadStatus,
		RollbackStatus:       rollbackStatus,
		Metadata:             heartbeatMetadata(cfg),
	}
}

func agentCapabilities(cfg config.Config) []string {
	if !cfg.ResolverCacheInvalidationEnabled {
		return nil
	}
	for _, role := range cfg.Roles {
		if role == "resolver" {
			return []string{"resolver-cache-invalidation-v1"}
		}
	}
	return nil
}

func heartbeatMetadata(cfg config.Config) map[string]any {
	return map[string]any{
		"serviceController":                      cfg.ServiceController,
		"applyEnabled":                           cfg.AllowApply,
		"serviceReloadEnabled":                   cfg.AllowServiceReload,
		"serviceRestartEnabled":                  cfg.AllowServiceRestart,
		"healthGateEnabled":                      cfg.HealthGateEnabled,
		"autoRollbackEnabled":                    cfg.AutoRollbackOnHealthFailure,
		"allowRollbackEnabled":                   cfg.AllowRollback,
		"dnsProbesEnabled":                       cfg.EnableDNSProbes,
		"validationEnabled":                      cfg.EnableConfigValidation,
		"requireDNSProbeSuccess":                 cfg.RequireDNSProbeSuccess,
		"healthGateFailOnProbeError":             cfg.HealthGateFailOnProbeError,
		"runtimeProfile":                         cfg.RuntimeProfile,
		"expectedEnvironment":                    cfg.ExpectedEnvironment,
		"authMode":                               cfg.AuthMode,
		"requireMTLS":                            cfg.RequireMTLS,
		"allowInsecureHTTP":                      cfg.AllowInsecureHTTP,
		"verifyDesiredStateSignature":            cfg.VerifyDesiredStateSignature,
		"desiredStateExpiryEnforced":             cfg.DesiredStateExpiryEnforced,
		"requireZoneDeliveryFences":              cfg.RequireZoneDeliveryFences,
		"zoneWriterEnabled":                      cfg.ZoneWriterEnabled,
		"resolverCacheInvalidationEnabled":       cfg.ResolverCacheInvalidationEnabled,
		"nodeCredentialRotationEnabled":          cfg.NodeCredentialRotationEnabled,
		"certificateRenewalEnabled":              cfg.CertificateRenewalEnabled,
		"certificateKeyRotationEnabled":          cfg.CertificateKeyRotationEnabled,
		"nodeCredentialFileConfigured":           cfg.NodeCredentialFile != "",
		"desiredStateSigningPublicKeyConfigured": cfg.DesiredStateSigningPublicKeyFile != "",
	}
}

func managerApplyStatus(status string) string {
	switch status {
	case "succeeded":
		return "succeeded"
	case "dry_run":
		return "succeeded"
	default:
		return "failed"
	}
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func operationalClientForConfig(cfg config.Config) (enrollment.Client, error) {
	mode, err := exactAgentAuthMode(cfg.AuthMode)
	if err != nil {
		return enrollment.Client{}, err
	}
	if cfg.RequireMTLS && mode != "mtls" {
		return enrollment.Client{}, errors.New("requireMTLS requires explicit mtls authMode")
	}
	switch mode {
	case "bearer":
		explicitTLS, err := hasExplicitTLSPaths(cfg)
		if err != nil {
			return enrollment.Client{}, err
		}
		if !explicitTLS {
			return enrollment.NewClient(cfg.ManagerURL), nil
		}
		paths, err := certPathsForExactConfig(cfg)
		if err != nil {
			return enrollment.Client{}, err
		}
		return clientWithOptionalTLS(cfg, paths)
	case "mtls":
		if err := requireHTTPSManagerURL(cfg.ManagerURL); err != nil {
			return enrollment.Client{}, err
		}
		paths, err := certPathsForExactConfig(cfg)
		if err != nil {
			return enrollment.Client{}, err
		}
		if err := validateOperationalNodeCertificateIdentity(paths, cfg.Hostname); err != nil {
			return enrollment.Client{}, err
		}
		tlsConfig, err := mtls.ClientTLSConfigRequired(paths)
		if err != nil {
			return enrollment.Client{}, fmt.Errorf("load required mTLS material: %w", err)
		}
		return managerClientWithTLS(cfg.ManagerURL, tlsConfig), nil
	case "auto":
		if !isHTTPSManagerURL(cfg.ManagerURL) {
			// Compatibility-only lab bootstrap mode: certificates may be issued and
			// inspected, but an HTTP Manager cannot provide mTLS. Production must
			// select explicit mtls mode over HTTPS.
			return enrollment.NewClient(cfg.ManagerURL), nil
		}
		paths, err := certPathsForExactConfig(cfg)
		if err != nil {
			return enrollment.Client{}, err
		}
		present, err := completeTLSMaterialPresent(paths)
		if err != nil {
			return enrollment.Client{}, err
		}
		if !present {
			return enrollment.NewClient(cfg.ManagerURL), nil
		}
		if err := requireHTTPSManagerURL(cfg.ManagerURL); err != nil {
			return enrollment.Client{}, err
		}
		if err := validateOperationalNodeCertificateIdentity(paths, cfg.Hostname); err != nil {
			return enrollment.Client{}, err
		}
		tlsConfig, err := mtls.ClientTLSConfigRequired(paths)
		if err != nil {
			return enrollment.Client{}, fmt.Errorf("load auto-discovered mTLS material: %w", err)
		}
		return managerClientWithTLS(cfg.ManagerURL, tlsConfig), nil
	default:
		return enrollment.Client{}, fmt.Errorf("unsupported agent auth mode %q", cfg.AuthMode)
	}
}

func validateOperationalNodeCertificateIdentity(paths mtls.ConfigPaths, hostname string) error {
	certPEM, _, err := mtls.ReadCertificateMaterial(paths)
	if err != nil {
		return fmt.Errorf("read operational mTLS node certificate identity: %w", err)
	}
	if err := mtls.ValidateNodeCertificateIdentity(string(certPEM), hostname); err != nil {
		return fmt.Errorf("validate operational mTLS node certificate identity: %w", err)
	}
	return nil
}

func enrollmentClientForConfig(cfg config.Config) (enrollment.Client, error) {
	mode, err := exactAgentAuthMode(cfg.AuthMode)
	if err != nil {
		return enrollment.Client{}, err
	}
	explicitTLS, err := hasExplicitTLSPaths(cfg)
	if err != nil {
		return enrollment.Client{}, err
	}
	if mode != "mtls" && mode != "auto" && !explicitTLS {
		if mode != "bearer" {
			return enrollment.Client{}, fmt.Errorf("unsupported agent auth mode %q", cfg.AuthMode)
		}
		return enrollment.NewClient(cfg.ManagerURL), nil
	}
	if mode == "auto" && !isHTTPSManagerURL(cfg.ManagerURL) {
		return enrollment.NewClient(cfg.ManagerURL), nil
	}
	if err := requireHTTPSManagerURL(cfg.ManagerURL); err != nil {
		return enrollment.Client{}, err
	}
	paths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return enrollment.Client{}, err
	}
	// Enrollment bootstraps the first node certificate. Trust the configured
	// Manager CA when present, but do not pretend a missing client certificate is
	// usable mTLS identity.
	paths.CertFile = ""
	paths.KeyFile = ""
	if cfg.CACertPath == "" {
		if _, err := os.Stat(paths.CAFile); errors.Is(err, os.ErrNotExist) {
			paths.CAFile = ""
		} else if err != nil {
			return enrollment.Client{}, fmt.Errorf("inspect Manager CA certificate: %w", err)
		}
	}
	tlsConfig, err := mtls.ClientTLSConfig(paths)
	if err != nil {
		return enrollment.Client{}, fmt.Errorf("load enrollment TLS trust: %w", err)
	}
	return managerClientWithTLS(cfg.ManagerURL, tlsConfig), nil
}

func exactAgentAuthMode(value string) (string, error) {
	switch value {
	case "bearer", "auto", "mtls":
		return value, nil
	default:
		return "", fmt.Errorf("authMode must be bearer, auto, or mtls")
	}
}

func clientWithOptionalTLS(cfg config.Config, paths mtls.ConfigPaths) (enrollment.Client, error) {
	if err := requireHTTPSManagerURL(cfg.ManagerURL); err != nil {
		return enrollment.Client{}, err
	}
	tlsConfig, err := mtls.ClientTLSConfig(paths)
	if err != nil {
		return enrollment.Client{}, fmt.Errorf("load configured TLS material: %w", err)
	}
	return managerClientWithTLS(cfg.ManagerURL, tlsConfig), nil
}

func managerClientWithTLS(managerURL string, tlsConfig *tls.Config) enrollment.Client {
	return enrollment.NewClientWithHTTPClient(managerURL, &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	})
}

func requireHTTPSManagerURL(managerURL string) error {
	if !isHTTPSManagerURL(managerURL) {
		return errors.New("mTLS and custom TLS trust require an https Manager URL")
	}
	return nil
}

func isHTTPSManagerURL(managerURL string) bool {
	trimmed := strings.TrimSpace(managerURL)
	if trimmed == "" || trimmed != managerURL {
		return false
	}
	if !utf8.ValidString(trimmed) || strings.ContainsRune(trimmed, utf8.RuneError) || strings.ContainsFunc(trimmed, unicode.IsControl) {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return false
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return false
	}
	if escapedPath := parsed.EscapedPath(); escapedPath != "" && escapedPath != "/" {
		return false
	}
	if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return false
		}
	}
	return true
}

func hasExplicitTLSPaths(cfg config.Config) (bool, error) {
	configured := false
	for _, material := range []struct {
		name string
		path string
	}{
		{name: "caCertPath", path: cfg.CACertPath},
		{name: "clientCertPath", path: cfg.ClientCertPath},
		{name: "clientKeyPath", path: cfg.ClientKeyPath},
	} {
		if material.path == "" {
			continue
		}
		if _, err := exactOptionalTLSMaterialPath(material.name, material.path); err != nil {
			return false, err
		}
		configured = true
	}
	return configured, nil
}

func exactOptionalAbsolutePath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	cleaned := filepath.Clean(trimmed)
	if path != trimmed || trimmed == "" || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(trimmed) || cleaned != trimmed || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", errors.New("must be an exact absolute path")
	}
	return path, nil
}

func exactOptionalTLSMaterialPath(name string, path string) (string, error) {
	exactPath, err := exactOptionalAbsolutePath(path)
	if err != nil {
		return "", fmt.Errorf("%s TLS material path must be exact", name)
	}
	return exactPath, nil
}

func exactOptionalDNSProbesFile(path string) (string, bool, error) {
	if path == "" {
		return "", false, nil
	}
	exactPath, err := exactOptionalAbsolutePath(path)
	if err != nil {
		return "", false, errors.New("dnsProbesFile must be an exact absolute path")
	}
	return exactPath, true, nil
}

func exactStateDir(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	cleaned := filepath.Clean(trimmed)
	if path != trimmed || trimmed == "" || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(trimmed) || cleaned != trimmed || cleaned == string(filepath.Separator) || filepath.Base(cleaned) == "." {
		return "", errors.New("stateDir must be an exact absolute path")
	}
	return path, nil
}

func validateCommandProductionPosture(cfg config.Config) error {
	if cfg.RuntimeProfile == "lab" {
		return nil
	}
	return config.Validate(cfg)
}

func completeTLSMaterialPresent(paths mtls.ConfigPaths) (bool, error) {
	if strings.TrimSpace(paths.BundleFile) != "" || strings.TrimSpace(paths.BundlePointerFile) != "" {
		bundlePath, bundlePathErr := mtls.ActiveBundlePath(paths)
		if bundlePathErr != nil {
			return false, fmt.Errorf("inspect TLS bundle: %w", bundlePathErr)
		}
		bundleInfo, bundleErr := os.Stat(bundlePath)
		switch {
		case bundlePath == "":
			// No bundled identity has been provisioned yet; inspect the
			// compatibility direct-file projection below.
		case bundleErr == nil && !bundleInfo.Mode().IsRegular():
			return false, fmt.Errorf("TLS bundle path is not a regular file: %s", bundlePath)
		case bundleErr == nil:
			keyInfo, keyErr := os.Stat(paths.KeyFile)
			if keyErr != nil {
				if errors.Is(keyErr, os.ErrNotExist) {
					return false, errors.New("TLS bundle exists but node private key is missing")
				}
				return false, fmt.Errorf("inspect node private key: %w", keyErr)
			}
			if !keyInfo.Mode().IsRegular() {
				return false, fmt.Errorf("TLS private key path is not a regular file: %s", paths.KeyFile)
			}
			return true, nil
		case bundleErr != nil && !errors.Is(bundleErr, os.ErrNotExist):
			return false, fmt.Errorf("inspect TLS bundle: %w", bundleErr)
		}
	}
	present := 0
	for _, path := range []string{paths.CAFile, paths.CertFile, paths.KeyFile} {
		info, err := os.Stat(path)
		switch {
		case err == nil && info.Mode().IsRegular():
			present++
		case err == nil:
			return false, fmt.Errorf("TLS material path is not a regular file: %s", path)
		case errors.Is(err, os.ErrNotExist):
		default:
			return false, fmt.Errorf("inspect TLS material: %w", err)
		}
	}
	if present == 0 {
		return false, nil
	}
	if present != 3 {
		return false, errors.New("auto auth found incomplete TLS material; CA, certificate, and key must all be present")
	}
	return true, nil
}

func certPathsForConfig(cfg config.Config) mtls.ConfigPaths {
	paths := mtls.DefaultCertPaths(cfg.StateDir)
	if cfg.CACertPath != "" || cfg.ClientCertPath != "" || cfg.ClientKeyPath != "" {
		// Explicit paths are a compatibility/custom deployment contract; do not
		// silently redirect them to the default generation-pointer bundle.
		paths.BundleFile = ""
		paths.BundleDir = ""
		paths.BundlePointerFile = ""
	}
	if cfg.CACertPath != "" {
		paths.CAFile = cfg.CACertPath
	}
	if cfg.ClientCertPath != "" {
		paths.CertFile = cfg.ClientCertPath
	}
	if cfg.ClientKeyPath != "" {
		paths.KeyFile = cfg.ClientKeyPath
	}
	return paths
}

func certPathsForExactConfig(cfg config.Config) (mtls.ConfigPaths, error) {
	if _, err := exactStateDir(cfg.StateDir); err != nil {
		return mtls.ConfigPaths{}, err
	}
	if _, err := hasExplicitTLSPaths(cfg); err != nil {
		return mtls.ConfigPaths{}, err
	}
	return certPathsForConfig(cfg), nil
}

func wantsCertificate(cfg config.Config) bool {
	return cfg.AuthMode == "mtls" || cfg.AuthMode == "auto" || cfg.CACertPath != "" || cfg.ClientCertPath != "" || cfg.ClientKeyPath != ""
}

func verifyDesiredState(cfg config.Config, desired enrollment.DesiredState) (string, error) {
	verificationTime := time.Now().UTC()
	if len(desired.ZoneRecordSets) > 0 {
		// A renderer-only Agent must never acknowledge a DNS serving payload it
		// cannot apply or verify. The gateway is an explicit opt-in so existing
		// lab profiles remain renderer-only and production cannot accidentally
		// fall back to a direct PowerDNS path.
		if !cfg.ZoneWriterEnabled {
			return "failed", errors.New("desired state contains zone record sets but the local writer gateway is disabled")
		}
		if !cfg.RequireZoneDeliveryFences {
			return "failed", errors.New("zone record sets require the Agent zone delivery fence policy")
		}
		if _, err := desiredStateWriterRequests(desired); err != nil {
			return "failed", fmt.Errorf("desired state zone record-set payload is invalid: %w", err)
		}
	}
	if len(desired.ZoneRecordSets) > 0 || len(desired.ZoneDigests) > 0 || len(desired.RecordSetDigests) > 0 {
		if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced {
			return "failed", errors.New("zone record-set digests require signature verification and expiry enforcement")
		}
		if err := validateDesiredStateZoneDigests(desired.ZoneRecordSets, desired.ZoneDigests); err != nil {
			return "failed", err
		}
		if err := validateDesiredStateRecordSetDigests(desired.ZoneRecordSets, desired.RecordSetDigests); err != nil {
			return "failed", err
		}
	}
	if len(desired.ZoneDeliveryFences) > 0 || len(desired.ZoneEpochs) > 0 || len(desired.RecoveryEpochs) > 0 || len(desired.FencingTokens) > 0 {
		if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced {
			return "failed", errors.New("zone delivery fences require signature verification and expiry enforcement")
		}
		if strings.TrimSpace(desired.NotBefore) == "" {
			return "failed", errors.New("desired state not-before time is missing")
		}
		if err := validateDesiredStateZoneEpochs(desired.ZoneDeliveryFences, desired.ZoneEpochs); err != nil {
			return "failed", err
		}
		if err := validateDesiredStateRecoveryEpochs(desired.ZoneDeliveryFences, desired.RecoveryEpochs); err != nil {
			return "failed", err
		}
		if err := validateDesiredStateFencingTokens(desired.ZoneDeliveryFences, desired.FencingTokens); err != nil {
			return "failed", err
		}
		if !containsRole(cfg.Roles, "auth-primary") || !containsRole(desired.Roles, "auth-primary") {
			return "failed", errors.New("zone delivery fences require auth-primary local and desired roles")
		}
		fences := stateZoneDeliveryFences(desired.ZoneDeliveryFences)
		if err := state.ValidateZoneDeliveryFences(fences); err != nil {
			return "failed", errors.New("desired state zone delivery fences are invalid")
		}
		allowedZones := make(map[string]struct{}, len(desired.InternalZones))
		for _, zoneName := range desired.InternalZones {
			if !validDesiredStateInternalZone(zoneName) {
				return "failed", errors.New("desired state internal zone scope is invalid")
			}
			allowedZones[zoneName] = struct{}{}
		}
		for _, fence := range desired.ZoneDeliveryFences {
			if fence.NotBefore != desired.NotBefore || fence.ExpiresAt != desired.ExpiresAt {
				return "failed", errors.New("zone delivery fence validity does not match the desired-state envelope")
			}
			notBefore, err := parseDesiredStateTime(fence.NotBefore)
			if err != nil {
				return "failed", errors.New("zone delivery fence validity window is invalid")
			}
			expiresAt, err := parseDesiredStateTime(fence.ExpiresAt)
			if err != nil || !expiresAt.After(notBefore) {
				return "failed", errors.New("zone delivery fence validity window is invalid")
			}
			if verificationTime.Before(notBefore) {
				return "failed", errors.New("zone delivery fence is not yet valid")
			}
			if _, ok := allowedZones[fence.ZoneName]; !ok {
				return "failed", errors.New("zone delivery fence is outside desired-state internal zone scope")
			}
		}
	}
	if cfg.RequireZoneDeliveryFences && containsRole(cfg.Roles, "auth-primary") && containsRole(desired.Roles, "auth-primary") && len(desired.InternalZones) > 0 {
		covered := make(map[string]struct{}, len(desired.ZoneDeliveryFences))
		for _, fence := range desired.ZoneDeliveryFences {
			covered[deliveryFenceZoneKey(fence.ZoneName)] = struct{}{}
		}
		for _, zoneName := range desired.InternalZones {
			if !validDesiredStateInternalZone(zoneName) {
				return "failed", errors.New("desired state internal zone scope is invalid")
			}
			if _, ok := covered[deliveryFenceZoneKey(zoneName)]; !ok {
				return "failed", fmt.Errorf("required zone delivery fence is missing for %s", strings.TrimSpace(zoneName))
			}
		}
	}
	if (cfg.DesiredStateExpiryEnforced || cfg.VerifyDesiredStateSignature) && desired.Generation <= 0 {
		return "failed", errors.New("desired state generation is missing or invalid")
	}
	if cfg.DesiredStateExpiryEnforced || cfg.VerifyDesiredStateSignature {
		if strings.TrimSpace(desired.Nonce) == "" {
			return "failed", errors.New("desired state nonce is missing")
		}
		if !validWriterIdentity(desired.Nonce, maxDesiredStateNonceBytes) {
			return "failed", errors.New("desired state nonce is invalid")
		}
	}
	if cfg.DesiredStateExpiryEnforced {
		if strings.TrimSpace(desired.ExpiresAt) == "" {
			return "failed", errors.New("desired state expiry is missing")
		}
		if strings.TrimSpace(desired.IssuedAt) == "" {
			return "failed", errors.New("desired state issue time is missing")
		}
		if strings.TrimSpace(desired.NotBefore) == "" {
			return "failed", errors.New("desired state not-before time is missing")
		}
		if cfg.DesiredStateMaxAgeSeconds <= 0 {
			return "failed", errors.New("desired state maximum age is invalid")
		}
		expiresAt, err := parseDesiredStateTime(desired.ExpiresAt)
		if err != nil {
			return "failed", errors.New("desired state expiry is invalid")
		}
		issuedAt, err := parseDesiredStateTime(desired.IssuedAt)
		if err != nil {
			return "failed", errors.New("desired state issue time is invalid")
		}
		notBefore, err := parseDesiredStateTime(desired.NotBefore)
		if err != nil {
			return "failed", errors.New("desired state not-before time is invalid")
		}
		if desired.NotBefore != desired.IssuedAt {
			return "failed", errors.New("desired state not-before time does not match issue time")
		}
		now := verificationTime
		if !expiresAt.After(now) {
			return "failed", errors.New("desired state is expired")
		}
		if !expiresAt.After(notBefore) {
			return "failed", errors.New("desired state expiry must follow its not-before time")
		}
		if expiresAt.Sub(issuedAt) > time.Duration(cfg.DesiredStateMaxAgeSeconds)*time.Second {
			return "failed", errors.New("desired state validity exceeds the configured maximum age")
		}
		if now.Before(notBefore) {
			return "failed", errors.New("desired state is not yet valid")
		}
		if issuedAt.After(now.Add(5 * time.Minute)) {
			return "failed", errors.New("desired state issue time is too far in the future")
		}
		if now.Sub(issuedAt) > time.Duration(cfg.DesiredStateMaxAgeSeconds)*time.Second {
			return "failed", errors.New("desired state is older than the configured maximum age")
		}
	}
	if !cfg.VerifyDesiredStateSignature {
		return "not_required", nil
	}
	if desired.Signature == nil {
		return "failed", fmt.Errorf("desired state signature is missing")
	}
	if desired.SchemaVersion != enrollment.DesiredStateSchemaVersion {
		return "failed", errors.New("desired state schema version is unsupported")
	}
	if desired.ContractVersion != enrollment.DesiredStateContractVersion {
		return "failed", errors.New("desired state contract version is unsupported")
	}
	expectedEnvironment, err := exactDesiredStateEnvironment(cfg.ExpectedEnvironment)
	if err != nil {
		return "failed", err
	}
	if strings.TrimSpace(desired.Environment) == "" {
		return "failed", errors.New("desired state environment is missing")
	}
	if desired.Environment != expectedEnvironment {
		return "failed", errors.New("desired state environment does not match configured environment")
	}
	expectedSite, err := exactDesiredStateSite(cfg.Site)
	if err != nil {
		return "failed", err
	}
	if strings.TrimSpace(desired.Site) == "" {
		return "failed", errors.New("desired state site is missing")
	}
	if desired.Site != expectedSite {
		return "failed", errors.New("desired state site does not match configured site")
	}
	if strings.TrimSpace(desired.SigningKeyID) == "" {
		return "failed", errors.New("desired state signing key id is missing")
	}
	if desired.SigningKeyID != desired.Signature.KeyID {
		return "failed", errors.New("desired state signing key id does not match signature metadata")
	}
	if strings.TrimSpace(desired.PayloadHash) == "" {
		return "failed", errors.New("desired state payload hash is missing")
	}
	if desired.PayloadHash != desired.Signature.PayloadHash {
		return "failed", errors.New("desired state payload hash does not match signature metadata")
	}
	if desired.Signature.SignedAt != desired.IssuedAt {
		return "failed", errors.New("desired state signature time does not match issue time")
	}
	draft := desired
	draft.PayloadHash = ""
	draft.Signature = nil
	err = agentsigning.Verify(draft, agentsigning.Metadata{
		Algorithm:   desired.Signature.Algorithm,
		KeyID:       desired.Signature.KeyID,
		Signature:   desired.Signature.Signature,
		PayloadHash: desired.Signature.PayloadHash,
		SignedAt:    desired.Signature.SignedAt,
		PublicKey:   desired.Signature.PublicKey,
	}, cfg.DesiredStateSigningPublicKeyFile)
	if err != nil {
		return "failed", err
	}
	return "verified", nil
}

func exactDesiredStateEnvironment(value string) (string, error) {
	if value == "" {
		return enrollment.DesiredStateEnvironmentLab, nil
	}
	if value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return "", errors.New("configured environment is invalid")
	}
	switch value {
	case enrollment.DesiredStateEnvironmentLab, enrollment.DesiredStateEnvironmentStaging, enrollment.DesiredStateEnvironmentProduction:
		return value, nil
	default:
		return "", errors.New("configured environment is invalid")
	}
}

func exactDesiredStateSite(value string) (string, error) {
	if value == "" || len(value) > 128 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return "", errors.New("configured site is invalid")
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return "", errors.New("configured site is invalid")
		}
	}
	return value, nil
}

func deliveryFenceZoneKey(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func validDesiredStateInternalZone(value string) bool {
	if value == "." || value == "" || value != strings.TrimSpace(value) || value != strings.ToLower(value) ||
		len(value) > 254 || !strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func containsRole(roles []string, expected string) bool {
	for _, role := range roles {
		if role == expected {
			return true
		}
	}
	return false
}

func verifyDesiredStateScope(expectedNodeID string, desired enrollment.DesiredState) error {
	if !validWriterIdentity(expectedNodeID, maxDesiredStateNodeIDBytes) {
		if strings.TrimSpace(expectedNodeID) == "" {
			return errors.New("local node identity is missing")
		}
		return errors.New("local node identity is invalid")
	}
	if !validWriterIdentity(desired.NodeID, maxDesiredStateNodeIDBytes) {
		if strings.TrimSpace(desired.NodeID) == "" {
			return errors.New("desired state node identity is missing")
		}
		return errors.New("desired state node identity is invalid")
	}
	if desired.NodeID != expectedNodeID {
		return errors.New("desired state is scoped to a different node")
	}
	return nil
}

func validateDesiredStateZoneEpochs(fences []enrollment.ZoneDeliveryFence, epochs []enrollment.DesiredStateZoneEpoch) error {
	if len(fences) == 0 {
		if len(epochs) > 0 {
			return errors.New("desired state zone epochs require zone delivery fences")
		}
		return nil
	}
	if len(epochs) == 0 {
		return errors.New("desired state zone epochs are missing")
	}
	if len(epochs) != len(fences) {
		return errors.New("desired state zone epochs do not match zone delivery fences")
	}
	for index, fence := range fences {
		epoch := epochs[index]
		if epoch.ZoneID != fence.ZoneID || epoch.ZoneName != fence.ZoneName ||
			epoch.ZoneGeneration != fence.ZoneGeneration || epoch.ZoneEpoch != fence.ZoneEpoch {
			return errors.New("desired state zone epochs do not match zone delivery fences")
		}
	}
	return nil
}

func validateDesiredStateRecoveryEpochs(fences []enrollment.ZoneDeliveryFence, epochs []enrollment.DesiredStateRecoveryEpoch) error {
	if len(fences) == 0 {
		if len(epochs) > 0 {
			return errors.New("desired state recovery epochs require zone delivery fences")
		}
		return nil
	}
	if len(epochs) == 0 {
		return errors.New("desired state recovery epochs are missing")
	}
	if len(epochs) != len(fences) {
		return errors.New("desired state recovery epochs do not match zone delivery fences")
	}
	for index, fence := range fences {
		epoch := epochs[index]
		if epoch.ZoneID != fence.ZoneID || epoch.ZoneName != fence.ZoneName ||
			epoch.ZoneGeneration != fence.ZoneGeneration || epoch.RecoveryEpoch != fence.RecoveryEpoch {
			return errors.New("desired state recovery epochs do not match zone delivery fences")
		}
	}
	return nil
}

func validateDesiredStateFencingTokens(fences []enrollment.ZoneDeliveryFence, tokens []enrollment.DesiredStateFencingToken) error {
	if len(fences) == 0 {
		if len(tokens) > 0 {
			return errors.New("desired state fencing tokens require zone delivery fences")
		}
		return nil
	}
	if len(tokens) == 0 {
		return errors.New("desired state fencing tokens are missing")
	}
	if len(tokens) != len(fences) {
		return errors.New("desired state fencing tokens do not match zone delivery fences")
	}
	for index, fence := range fences {
		token := tokens[index]
		if token.ZoneID != fence.ZoneID || token.ZoneName != fence.ZoneName ||
			token.ZoneGeneration != fence.ZoneGeneration || token.FencingToken != fence.FencingToken {
			return errors.New("desired state fencing tokens do not match zone delivery fences")
		}
	}
	return nil
}

func validateDesiredStateZoneDigests(zones []enrollment.DesiredStateZone, digests []enrollment.DesiredStateZoneDigest) error {
	if len(zones) == 0 {
		if len(digests) > 0 {
			return errors.New("desired state zone digests require zone record sets")
		}
		return nil
	}
	if len(digests) == 0 {
		return errors.New("desired state zone digests are missing")
	}
	if len(digests) != len(zones) {
		return errors.New("desired state zone digests do not match zone record sets")
	}
	for index, zone := range zones {
		digest := digests[index]
		if digest.ZoneID != zone.ZoneID || digest.ZoneName != zone.ZoneName ||
			digest.ZoneGeneration != zone.ZoneGeneration || digest.DesiredZoneHash != zone.DesiredZoneHash {
			return errors.New("desired state zone digests do not match zone record sets")
		}
	}
	return nil
}

func validateDesiredStateRecordSetDigests(zones []enrollment.DesiredStateZone, digests []enrollment.DesiredStateRecordSetDigest) error {
	if len(zones) == 0 {
		if len(digests) > 0 {
			return errors.New("desired state record-set digests require zone record sets")
		}
		return nil
	}
	expected := 0
	for _, zone := range zones {
		expected += len(zone.RecordSets)
	}
	if len(digests) == 0 {
		return errors.New("desired state record-set digests are missing")
	}
	if len(digests) != expected {
		return errors.New("desired state record-set digests do not match zone record sets")
	}
	digestIndex := 0
	for _, zone := range zones {
		for _, recordSet := range zone.RecordSets {
			digest := digests[digestIndex]
			if digest.ZoneID != zone.ZoneID || digest.ZoneName != zone.ZoneName ||
				digest.ZoneGeneration != zone.ZoneGeneration || digest.Name != recordSet.Name ||
				digest.Type != recordSet.Type || digest.RecordSetHash != recordSet.RecordSetHash ||
				digest.DesiredZoneHash != zone.DesiredZoneHash {
				return errors.New("desired state record-set digests do not match zone record sets")
			}
			digestIndex++
		}
	}
	return nil
}

func parseDesiredStateTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, errors.New("desired state timestamp is not canonical UTC")
	}
	return parsed.UTC(), nil
}

func runHealthGate(cfg config.Config, desired enrollment.DesiredState, result agentapply.Result) string {
	if !cfg.HealthGateEnabled {
		return "disabled"
	}
	if result.Status == "dry_run" {
		return "skipped_dry_run"
	}
	if result.Status != "succeeded" {
		return "failed"
	}
	if desired.ConfigVersion == "" || result.Manifest.ConfigVersion != desired.ConfigVersion {
		return "failed"
	}
	return "passed"
}

func runHealthGateV2(cfg config.Config, desired enrollment.DesiredState, result agentapply.Result, validation agentapply.ValidationResult, serviceValidation []service.Result, serviceActions []service.Result, probes []dnsprobe.Result) string {
	if !cfg.HealthGateEnabled {
		return "disabled"
	}
	if result.Status == "dry_run" {
		return "skipped_dry_run"
	}
	if result.Status != "succeeded" {
		return "failed"
	}
	if desired.ConfigVersion == "" || result.Manifest.ConfigVersion != desired.ConfigVersion {
		return "failed"
	}
	if validation.Status == "failed" || hasFailedServiceResult(serviceValidation) || hasFailedServiceResult(serviceActions) {
		return "failed"
	}
	// An explicitly enabled service boundary must produce a concrete reload and
	// status result. Treat skipped/unknown results as a failed activation rather
	// than reporting success for files that may not be served by any daemon.
	if cfg.AllowServiceReload && hasUnsuccessfulServiceResult(serviceActions) {
		return "failed"
	}
	if dnsProbeStatus(cfg, probes) == "failed" {
		return "failed"
	}
	return "passed"
}

func serviceReloadStatus(cfg config.Config) string {
	if !cfg.AllowServiceReload {
		return "skipped"
	}
	return "noop"
}

func serviceController(cfg config.Config) service.Controller {
	timeout := time.Duration(cfg.ServiceActionTimeoutSeconds) * time.Second
	return service.NewController(service.Options{
		Mode:           cfg.ServiceController,
		Timeout:        timeout,
		AllowRestart:   cfg.AllowServiceRestart,
		SystemdEnabled: cfg.AllowServiceReload,
		Commands: service.CommandSet{
			Validate: map[string]string{
				service.ServicePowerDNS: cfg.ValidatePowerDNSCmd,
				service.ServiceUnbound:  cfg.ValidateUnboundCmd,
				service.ServiceDNSDist:  cfg.ValidateDNSDistCmd,
			},
			Reload: map[string]string{
				service.ServicePowerDNS: cfg.ReloadPowerDNSCmd,
				service.ServiceUnbound:  cfg.ReloadUnboundCmd,
				service.ServiceDNSDist:  cfg.ReloadDNSDistCmd,
			},
			Status: map[string]string{
				service.ServicePowerDNS: cfg.StatusPowerDNSCmd,
				service.ServiceUnbound:  cfg.StatusUnboundCmd,
				service.ServiceDNSDist:  cfg.StatusDNSDistCmd,
			},
		},
	})
}

func runServiceValidation(cfg config.Config, controller service.Controller, services []string) []service.Result {
	return runServiceValidationContext(context.Background(), cfg, controller, services)
}

func runServiceValidationContext(ctx context.Context, cfg config.Config, controller service.Controller, services []string) []service.Result {
	results := []service.Result{}
	if !cfg.EnableConfigValidation {
		return results
	}
	for _, serviceName := range services {
		result := controller.Validate(ctx, serviceName)
		if result.Status != "skipped" {
			results = append(results, result)
		}
	}
	return results
}

func runServiceActions(cfg config.Config, controller service.Controller, services []string) []service.Result {
	return runServiceActionsContext(context.Background(), cfg, controller, services)
}

func runServiceActionsContext(ctx context.Context, cfg config.Config, controller service.Controller, services []string) []service.Result {
	results := []service.Result{}
	for _, serviceName := range services {
		if cfg.AllowServiceReload {
			results = append(results, controller.Reload(ctx, serviceName))
		} else {
			results = append(results, service.NoopController{}.Reload(ctx, serviceName))
		}
		results = append(results, controller.Status(ctx, serviceName))
	}
	return results
}

// rollbackAfterHealthFailure restores the previous generation and, when
// service reloads are enabled, re-applies the service boundary to the restored
// files. Filesystem rollback alone is insufficient: a daemon that already
// reloaded the failed generation can continue serving it after active/ is
// restored. The filesystem result is returned separately so callers can record
// the actual active generation even if service recovery itself fails.
func rollbackAfterHealthFailure(ctx context.Context, cfg config.Config, controller service.Controller, services []string) (agentapply.Result, string, []service.Result) {
	rollback, rollbackErr := agentapply.Rollback(cfg.StateDir)
	if rollbackErr != nil {
		return rollback, "failed", nil
	}
	if !cfg.AllowServiceReload {
		return rollback, rollback.Status, nil
	}
	recoveryActions := runServiceActionsContext(ctx, cfg, controller, services)
	if rollback.Status != "succeeded" || hasFailedServiceResult(recoveryActions) {
		return rollback, "failed", recoveryActions
	}
	return rollback, rollback.Status, recoveryActions
}

func runConfiguredDNSProbes(cfg config.Config) []dnsprobe.Result {
	return runConfiguredDNSProbesContext(context.Background(), cfg)
}

func runConfiguredDNSProbesContext(ctx context.Context, cfg config.Config) []dnsprobe.Result {
	if !cfg.EnableDNSProbes {
		return nil
	}
	probeFile, configured, err := exactOptionalDNSProbesFile(cfg.DNSProbesFile)
	if err != nil {
		return []dnsprobe.Result{{
			Name:      "load_dns_probes",
			Status:    "failed",
			Required:  true,
			Message:   err.Error(),
			StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
			EndedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		}}
	}
	if !configured {
		return nil
	}
	probes, err := dnsprobe.LoadFile(probeFile)
	if err != nil {
		return []dnsprobe.Result{{
			Name:      "load_dns_probes",
			Status:    "failed",
			Required:  true,
			Message:   err.Error(),
			StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
			EndedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		}}
	}
	return dnsprobe.RunAll(ctx, probes, cfg.DNSProbeTimeoutMS)
}

func runDesiredStateDNSProbesContext(ctx context.Context, cfg config.Config, desired enrollment.DesiredState) []dnsprobe.Result {
	if !cfg.EnableDNSProbes {
		return nil
	}
	return dnsprobe.RunAll(ctx, desired.ActivationProbes, cfg.DNSProbeTimeoutMS)
}

func validateRequiredDNSProbeConfiguration(cfg config.Config) error {
	if !cfg.AllowApply || !cfg.RequireDNSProbeSuccess {
		return nil
	}
	probeFile, configured, err := exactOptionalDNSProbesFile(cfg.DNSProbesFile)
	if err != nil {
		return err
	}
	if !cfg.EnableDNSProbes || !configured {
		return errors.New("required DNS probe configuration is unavailable")
	}
	probes, err := dnsprobe.LoadFile(probeFile)
	if err != nil {
		return fmt.Errorf("load required DNS probe configuration: %w", err)
	}
	if err := dnsprobe.ValidateActivationProbes(probes); err != nil {
		return fmt.Errorf("validate required DNS probe configuration: %w", err)
	}
	return nil
}

func validateRequiredDesiredStateDNSProbeConfiguration(cfg config.Config, desired enrollment.DesiredState) error {
	if !cfg.AllowApply {
		return nil
	}
	if _, _, err := exactOptionalDNSProbesFile(cfg.DNSProbesFile); err != nil {
		return err
	}
	if len(desired.ActivationProbes) == 0 && !cfg.RequireDNSProbeSuccess {
		return nil
	}
	if !cfg.EnableDNSProbes {
		return errors.New("desired-state DNS activation probes are disabled")
	}
	if err := dnsprobe.ValidateActivationProbes(desired.ActivationProbes); err != nil {
		return fmt.Errorf("validate desired-state DNS activation probes: %w", err)
	}
	return nil
}

func observeCurrentDNSActivationContext(ctx context.Context, cfg config.Config, desired enrollment.DesiredState) ([]dnsprobe.Result, string, string) {
	if !cfg.RequireDNSProbeSuccess {
		if cfg.HealthGateEnabled {
			return nil, "skipped", "passed"
		}
		return nil, "skipped", "disabled"
	}
	if err := validateRequiredDesiredStateDNSProbeConfiguration(cfg, desired); err != nil {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		results := []dnsprobe.Result{{
			Name:      "desired_state_activation_probes",
			Status:    "failed",
			Required:  true,
			Message:   err.Error(),
			StartedAt: now,
			EndedAt:   now,
		}}
		return results, "failed", "failed"
	}
	results := runDesiredStateDNSProbesContext(ctx, cfg, desired)
	probeStatus := dnsProbeStatus(cfg, results)
	if !cfg.HealthGateEnabled {
		return results, probeStatus, "disabled"
	}
	if probeStatus != "passed" {
		return results, probeStatus, "failed"
	}
	return results, probeStatus, "passed"
}

func hasFailedServiceResult(results []service.Result) bool {
	for _, result := range results {
		if result.Status == "failed" {
			return true
		}
	}
	return false
}

func hasUnsuccessfulServiceResult(results []service.Result) bool {
	for _, result := range results {
		if result.Status != "succeeded" {
			return true
		}
	}
	return false
}

func aggregateValidationStatus(validation agentapply.ValidationResult, serviceValidation []service.Result) string {
	if validation.Status == "failed" || hasFailedServiceResult(serviceValidation) {
		return "failed"
	}
	if validation.Status == "skipped" && len(serviceValidation) == 0 {
		return "skipped"
	}
	return "passed"
}

func aggregateProbeStatus(results []dnsprobe.Result, failOnProbeError bool) string {
	if len(results) == 0 {
		return "skipped"
	}
	for _, result := range results {
		if result.Status == "failed" && (result.Required || failOnProbeError) {
			return "failed"
		}
	}
	return "passed"
}

func dnsProbeStatus(cfg config.Config, results []dnsprobe.Result) string {
	status := aggregateProbeStatus(results, cfg.HealthGateFailOnProbeError)
	if !cfg.RequireDNSProbeSuccess {
		return status
	}
	if status != "passed" {
		return "failed"
	}
	required := 0
	for _, result := range results {
		if !result.Required {
			continue
		}
		required++
		if result.Status != "passed" {
			return "failed"
		}
	}
	if required == 0 {
		return "failed"
	}
	return "passed"
}

func applyDNSProbeStatus(cfg config.Config, applyStatus string, results []dnsprobe.Result) string {
	if applyStatus == "dry_run" {
		return "skipped"
	}
	return dnsProbeStatus(cfg, results)
}

func serviceReloadStatusFromResults(results []service.Result) string {
	if len(results) == 0 {
		return "skipped"
	}
	sawReload := false
	for _, result := range results {
		if result.Action != service.ActionReload {
			continue
		}
		sawReload = true
		if result.Status == "failed" {
			return "failed"
		}
		if result.Status == "succeeded" {
			return "succeeded"
		}
	}
	if !sawReload {
		return "skipped"
	}
	return "skipped"
}

func serviceHealthFromResults(results []service.Result, probes []dnsprobe.Result) []enrollment.ServiceHealth {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := []enrollment.ServiceHealth{}
	for _, result := range results {
		status := result.Status
		if status == "succeeded" {
			status = "healthy"
		}
		out = append(out, enrollment.ServiceHealth{
			Service:   result.Service,
			Status:    status,
			Detail:    result.Action + ": " + result.Message,
			CheckedAt: firstNonEmpty(result.FinishedAt, now),
		})
	}
	for _, probe := range probes {
		status := probe.Status
		if status == "passed" {
			status = "healthy"
		}
		out = append(out, enrollment.ServiceHealth{
			Service:   "dns_probe:" + probe.Name,
			Status:    status,
			Detail:    probe.Message,
			CheckedAt: firstNonEmpty(probe.EndedAt, now),
		})
	}
	return out
}

func certInfoIfAvailable(cfg config.Config) (mtls.CertificateInfo, error) {
	paths, err := certPathsForExactConfig(cfg)
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	certPath, err := mtls.CertificatePath(paths)
	if err != nil {
		return mtls.CertificateInfo{}, err
	}
	return mtls.Info(certPath)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
