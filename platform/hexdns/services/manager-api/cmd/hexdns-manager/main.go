package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"hexdns.local/manager-api/internal/api"
	"hexdns.local/manager-api/internal/config"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/telemetry"
)

var buildVersion = "development"

func main() {
	cfg, err := config.Load(buildVersion)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid product version configuration: %v\n", err)
		os.Exit(2)
	}
	logger := buildLogger(cfg)

	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(cfg.Version)
		return
	}

	startupCtx, startupCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer startupCancel()

	pgStore, err := store.OpenPostgres(startupCtx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to connect to PostgreSQL", "error", err)
		os.Exit(1)
	}
	defer pgStore.Close()

	dnsProvider, err := buildDNSProvider(cfg)
	if err != nil {
		logger.Error("failed to configure DNS provider", "provider", cfg.DNSProvider, "error", err)
		os.Exit(1)
	}

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "migrate":
			if err := runMigrate(startupCtx, pgStore, cfg.MigrationsDir); err != nil {
				logger.Error("migration failed", "error", err)
				os.Exit(1)
			}
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
			os.Exit(2)
		}
	}

	pkiManager, err := buildPKIManager(cfg)
	if err != nil {
		logger.Error("failed to configure node PKI", "mode", cfg.PKIMode, "error", err)
		os.Exit(1)
	}
	desiredStateSigner, err := buildDesiredStateSigner(cfg)
	if err != nil {
		logger.Error("failed to configure desired-state signing", "error", err)
		os.Exit(1)
	}
	secureTransmissionSnapshotSigner, err := buildSecureTransmissionSnapshotSigner(cfg)
	if err != nil {
		logger.Error("failed to configure Secure Transmission snapshot signing", "error", err)
		os.Exit(1)
	}
	if desiredStateSigner.Enabled() && secureTransmissionSnapshotSigner.Enabled() && desiredStateSigner.Info().ActiveKeyID == secureTransmissionSnapshotSigner.Info().ActiveKeyID {
		logger.Error("Secure Transmission snapshot signing key must be purpose-separated from desired-state signing")
		os.Exit(1)
	}
	secretsManager, err := buildSecretsManager(cfg)
	if err != nil {
		logger.Error("failed to configure secrets encryption", "mode", cfg.SecretsEncryptionMode, "error", err)
		os.Exit(1)
	}
	backupEncryptionManager, err := buildBackupEncryptionManager(cfg)
	if err != nil {
		logger.Error("failed to configure backup encryption", "mode", cfg.BackupEncryptionMode, "error", err)
		os.Exit(1)
	}
	oidcAuthenticator, err := buildOIDCAuthenticator(cfg)
	if err != nil {
		logger.Error("failed to configure OIDC authentication", "error", err)
		os.Exit(1)
	}
	ldapAuthenticator, err := buildLDAPAuthenticator(cfg)
	if err != nil {
		logger.Error("failed to configure LDAP authentication", "error", err)
		os.Exit(1)
	}
	dnsTelemetry, err := telemetry.New(telemetry.Config{
		Enabled:        cfg.DNSTelemetryEnabled,
		BaseURL:        cfg.DNSTelemetryPrometheusURL,
		Timeout:        time.Duration(cfg.DNSTelemetryTimeoutSeconds) * time.Second,
		Retention:      time.Duration(cfg.DNSTelemetryRetentionHours) * time.Hour,
		CacheTTL:       time.Duration(cfg.DNSTelemetryCacheTTLSeconds) * time.Second,
		MaxConcurrent:  cfg.DNSTelemetryMaxConcurrent,
		CAFile:         cfg.DNSTelemetryCAFile,
		ClientCertFile: cfg.DNSTelemetryClientCertFile,
		ClientKeyFile:  cfg.DNSTelemetryClientKeyFile,
		TLSServerName:  cfg.DNSTelemetryTLSServerName,
	})
	if err != nil {
		logger.Error("failed to configure DNS telemetry", "error", err)
		os.Exit(1)
	}

	srv := api.NewServer(api.ServerConfig{
		Version:                          cfg.Version,
		Store:                            pgStore,
		DNSProvider:                      dnsProvider,
		Logger:                           logger,
		AllowDirectDNSApply:              cfg.AllowDirectDNSApply,
		EnableZoneChangeSets:             cfg.EnableZoneChangeSets,
		AutoApproveLowRisk:               cfg.AutoApproveLowRisk,
		EnableWorkflowDNSExecution:       cfg.EnableWorkflowDNSExecution,
		RequiredApprovalsLow:             cfg.RequiredApprovalsLow,
		RequiredApprovalsMedium:          cfg.RequiredApprovalsMedium,
		RequiredApprovalsHigh:            cfg.RequiredApprovalsHigh,
		RequiredApprovalsCritical:        cfg.RequiredApprovalsCritical,
		MaxChangeItems:                   cfg.MaxChangeItems,
		BlockStaleDiffExecution:          cfg.BlockStaleDiffExecution,
		EnableWorkflowScheduler:          cfg.EnableWorkflowScheduler,
		EnableWorkflowRollback:           cfg.EnableWorkflowRollback,
		EnableResolverCacheInvalidation:  cfg.EnableResolverCacheInvalidation,
		PKIManager:                       pkiManager,
		DesiredStateSigner:               desiredStateSigner,
		SecureTransmissionSnapshotSigner: secureTransmissionSnapshotSigner,
		SecureTransmissionSnapshotClientCertificateSHA256: cfg.SecureTransmissionSnapshotClientCertificateSHA256,
		SecureTransmissionSnapshotV2SecurityApproved:      cfg.SecureTransmissionSnapshotV2SecurityApproved,
		DesiredStateExpiryEnforced:                        cfg.DesiredStateExpiryEnforced,
		DesiredStateMaxAge:                                time.Duration(cfg.DesiredStateMaxAgeSeconds) * time.Second,
		DesiredStateEnvironment:                           cfg.DesiredStateEnvironment,
		RequireAgentZoneDeliveryFences:                    cfg.RequireAgentZoneDeliveryFences,
		EnableAgentZoneRecordSets:                         cfg.EnableAgentZoneRecordSets,
		TLSRequireClientCertForAgent:                      cfg.TLSRequireClientCertForAgent,
		NodeCredentialTTL:                                 time.Duration(cfg.NodeCredentialTTLHours) * time.Hour,
		NodeCredentialRotationOverlap:                     time.Duration(cfg.NodeCredentialRotationOverlapMinutes) * time.Minute,
		NodeCertificateOverlap:                            time.Duration(cfg.NodeCertRotationOverlapMinutes) * time.Minute,
		EnableRestore:                                     cfg.EnableRestore,
		RestoreRequireConfirmation:                        cfg.RestoreRequireConfirmation,
		BackupDir:                                         cfg.BackupDir,
		SupportBundleDir:                                  cfg.SupportBundleDir,
		BackupRetentionDays:                               cfg.BackupRetentionDays,
		SupportBundleRetentionDays:                        cfg.SupportBundleRetentionDays,
		Metrics:                                           observabilityConfig(cfg),
		DNSTelemetry:                                      dnsTelemetry,
		EnableTopologyApply:                               cfg.EnableTopologyApply,
		EnableProductionTopologyApply:                     cfg.EnableProductionTopologyApply,
		RequireDeploymentPlanForTopologyApply:             cfg.RequireDeploymentPlanForTopologyApply,
		RequireBackupBeforeTopologyApply:                  cfg.RequireBackupBeforeTopologyApply,
		RequireAcceptanceForDeployment:                    cfg.RequireAcceptanceForDeployment,
		ReplicationCheckTimeout:                           time.Duration(cfg.ReplicationCheckTimeoutSeconds) * time.Second,
		ReplicationLagWarning:                             time.Duration(cfg.ReplicationLagWarningSeconds) * time.Second,
		EnableReplicationChecks:                           cfg.EnableReplicationChecks,
		TSIGRotationDays:                                  cfg.TSIGRotationDays,
		TSIGRotationOverlapHours:                          cfg.TSIGRotationOverlapHours,
		EnableTSIGAutoRotation:                            cfg.EnableTSIGAutoRotation,
		SecretsManager:                                    secretsManager,
		SecretsRequireTSIGEncryption:                      cfg.SecretsRequireEncryptionForTSIG,
		ReplicationLagCritical:                            time.Duration(cfg.ReplicationLagCriticalSeconds) * time.Second,
		ReplicationSLOEnabled:                             cfg.ReplicationSLOEnabled,
		PasswordPolicy:                                    passwordPolicyConfig(cfg),
		LoginMaxFailedAttempts:                            cfg.LoginMaxFailedAttempts,
		LoginLockoutDuration:                              time.Duration(cfg.LoginLockoutMinutes) * time.Minute,
		SessionTTL:                                        time.Duration(cfg.SessionTTLMinutes) * time.Minute,
		SessionIdleTimeout:                                time.Duration(cfg.SessionIdleTimeoutMinutes) * time.Minute,
		SessionAbsoluteTimeout:                            time.Duration(cfg.SessionAbsoluteTimeoutHours) * time.Hour,
		ActionAuthenticationMaxAge:                        time.Duration(cfg.ActionAuthenticationMaxAgeSeconds) * time.Second,
		APITokenDefaultTTL:                                time.Duration(cfg.APITokenDefaultTTLDays) * 24 * time.Hour,
		APITokenMaxTTL:                                    time.Duration(cfg.APITokenMaxTTLDays) * 24 * time.Hour,
		APITokenInactivityTTL:                             time.Duration(cfg.APITokenInactivityDays) * 24 * time.Hour,
		APITokenRotationWarning:                           time.Duration(cfg.APITokenRotationWarningDays) * 24 * time.Hour,
		BreakGlassEnabled:                                 cfg.BreakGlassEnabled,
		BreakGlassRequireLocal:                            cfg.BreakGlassRequireLocal,
		BreakGlassTTL:                                     time.Duration(cfg.BreakGlassTTLMinutes) * time.Minute,
		BackupEncryptionMode:                              cfg.BackupEncryptionMode,
		BackupRequireEncryption:                           cfg.BackupRequireEncryption,
		BackupEncryptionKeyFile:                           cfg.BackupEncryptionKeyFile,
		BackupEncryptionManager:                           backupEncryptionManager,
		IdentityProvider:                                  cfg.IdentityProvider,
		LDAPEnabled:                                       cfg.LDAPEnabled,
		LDAPAuthenticator:                                 apiLDAPAuthenticator(ldapAuthenticator),
		OIDCEnabled:                                       cfg.OIDCEnabled,
		OIDCAuthenticator:                                 apiOIDCAuthenticator(oidcAuthenticator),
		MFAEnabled:                                        cfg.MFAEnabled,
		MFARequiredForAdmins:                              cfg.MFARequiredForAdmins,
		AuditAnchorDir:                                    cfg.AuditAnchorDir,
		DNSSECEnabled:                                     cfg.DNSSECEnabled,
		SecureDNSEnabled:                                  cfg.SecureDNSEnabled,
		DNSProbeServer:                                    cfg.DNSProbeServer,
		DNSProbePort:                                      cfg.DNSProbePort,
		DNSProbeProtocol:                                  cfg.DNSProbeProtocol,
		DNSProbeTimeout:                                   time.Duration(cfg.DNSProbeTimeoutMS) * time.Millisecond,
		ACMEDNS01AuthoritativeServer:                      cfg.ACMEDNS01AuthoritativeServer,
		ACMEDNS01AuthoritativePort:                        cfg.ACMEDNS01AuthoritativePort,
		ACMEDNS01AuthoritativeProtocol:                    cfg.ACMEDNS01AuthoritativeProtocol,
		ACMEDNS01AuthoritativeTimeout:                     time.Duration(cfg.ACMEDNS01AuthoritativeTimeoutMS) * time.Millisecond,
		ACMEDNS01RequireAuthoritative:                     cfg.ACMEDNS01RequireAuthoritative,
		CORSEnabled:                                       cfg.CORSEnabled,
		CORSAllowedOrigins:                                splitCSV(cfg.CORSAllowedOrigins),
	})
	recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 10*time.Second)
	recoveredExecutions, err := srv.RecoverStaleWorkflowExecutions(
		recoveryCtx,
		time.Duration(cfg.WorkflowDispatchRecoveryAfterSeconds)*time.Second,
	)
	recoveryCancel()
	if err != nil {
		logger.Error("failed to recover stale workflow executions", "error", err)
		os.Exit(1)
	}
	if recoveredExecutions.Total() > 0 {
		logger.Warn("stale workflow executions require operator review",
			"pending_failed", recoveredExecutions.PendingFailed,
			"ambiguous", recoveredExecutions.Ambiguous)
	}
	providerRecoveryCtx, providerRecoveryCancel := context.WithTimeout(context.Background(), 10*time.Second)
	recoveredProviderMutations, err := srv.RecoverStaleZoneProviderMutations(
		providerRecoveryCtx,
		time.Duration(cfg.ProviderMutationRecoveryAfterSeconds)*time.Second,
	)
	providerRecoveryCancel()
	if err != nil {
		logger.Error("failed to recover stale zone provider mutations", "error", err)
		os.Exit(1)
	}
	if recoveredProviderMutations > 0 {
		logger.Warn("stale zone provider mutations require operator reconciliation", "ambiguous", recoveredProviderMutations)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	var certificateReloader *serverCertificateReloader
	var clientCAReloader *clientCAReloader
	if cfg.TLSEnabled {
		httpServer.Addr = cfg.TLSAddr
		tlsConfig, err := buildTLSConfig(cfg)
		if err != nil {
			logger.Error("failed to configure TLS", "error", err)
			os.Exit(1)
		}
		certificateReloader, err = newServerCertificateReloader(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			logger.Error("failed to load TLS certificate", "error", err)
			os.Exit(1)
		}
		tlsConfig.GetCertificate = certificateReloader.GetCertificate
		clientCAReloader, err = newClientCAReloader(cfg.TLSClientCAFile, tlsConfig)
		if err != nil {
			logger.Error("failed to configure TLS client CA reload", "error", err)
			os.Exit(1)
		}
		if clientCAReloader != nil {
			tlsConfig.GetConfigForClient = clientCAReloader.GetConfigForClient
		}
		httpServer.TLSConfig = tlsConfig
	}

	errCh := make(chan error, 3)
	runtimeCtx, runtimeCancel := context.WithCancel(context.Background())
	defer runtimeCancel()
	go runNodeCertificateOverlapCleanup(
		runtimeCtx,
		pgStore,
		time.Duration(cfg.NodeCertOverlapCleanupIntervalSeconds)*time.Second,
		logger,
	)
	go runBackupCleanup(
		runtimeCtx,
		pgStore,
		time.Duration(cfg.BackupCleanupIntervalSeconds)*time.Second,
		cfg.BackupDir,
		logger,
	)
	go runSupportBundleCleanup(
		runtimeCtx,
		pgStore,
		time.Duration(cfg.SupportBundleCleanupIntervalSeconds)*time.Second,
		cfg.SupportBundleDir,
		logger,
	)
	if cfg.EnableWorkflowSchedulerWorker {
		hostname, err := os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			hostname = "hexdns-manager"
		}
		workerID := fmt.Sprintf("%s-%d", hostname, os.Getpid())
		go func() {
			err := srv.RunWorkflowScheduler(runtimeCtx, api.WorkflowSchedulerConfig{
				WorkerID:     workerID,
				PollInterval: time.Duration(cfg.WorkflowSchedulerPollIntervalMS) * time.Millisecond,
				ClaimTTL:     time.Duration(cfg.WorkflowSchedulerClaimTTLSeconds) * time.Second,
				BatchSize:    cfg.WorkflowSchedulerBatchSize,
				RetryBase:    time.Duration(cfg.WorkflowSchedulerRetryBaseSeconds) * time.Second,
			})
			if err != nil && !errors.Is(err, context.Canceled) {
				errCh <- fmt.Errorf("workflow scheduler stopped: %w", err)
			}
		}()
		logger.Info("durable workflow scheduler enabled", "worker_id", workerID,
			"poll_interval_ms", cfg.WorkflowSchedulerPollIntervalMS,
			"claim_ttl_seconds", cfg.WorkflowSchedulerClaimTTLSeconds,
			"batch_size", cfg.WorkflowSchedulerBatchSize)
	}
	if cfg.EnableObservedStateWorker {
		targets, err := api.ParseObservedStateProbeTargets(cfg.ObservedStateProbeTargets)
		if err != nil {
			logger.Error("failed to configure observed state worker", "error", err)
			os.Exit(1)
		}
		watches, err := api.ParseObservedStateWatchSpecs(cfg.ObservedStateWatches)
		if err != nil {
			logger.Error("failed to configure observed state watches", "error", err)
			os.Exit(1)
		}
		if len(watches) == 0 {
			watches = []api.ObservedStateWatchSpec{{
				ZoneID:        cfg.ObservedStateZoneID,
				ZoneName:      cfg.ObservedStateZoneName,
				FQDN:          cfg.ObservedStateFQDN,
				RecordType:    cfg.ObservedStateRecordType,
				ExpectedRRSet: api.ParseObservedStateExpectedRRSet(cfg.ObservedStateExpectedRRSet),
				ExpectedTTL:   cfg.ObservedStateExpectedTTL,
			}}
		}
		hostname, err := os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			hostname = "hexdns-manager"
		}
		for i, watch := range watches {
			if strings.TrimSpace(watch.ZoneID) == "" || strings.TrimSpace(watch.FQDN) == "" {
				continue
			}
			workerID := fmt.Sprintf("observed-state-%s-%d-%d", hostname, os.Getpid(), i+1)
			go func(workerID string, watch api.ObservedStateWatchSpec) {
				err := srv.RunObservedStateWorker(runtimeCtx, api.ObservedStateWorkerConfig{
					WorkerID:      workerID,
					PollInterval:  time.Duration(cfg.ObservedStatePollIntervalMS) * time.Millisecond,
					Timeout:       time.Duration(cfg.ObservedStateTimeoutMS) * time.Millisecond,
					ZoneID:        watch.ZoneID,
					ZoneName:      watch.ZoneName,
					FQDN:          watch.FQDN,
					RecordType:    watch.RecordType,
					ExpectedRRSet: watch.ExpectedRRSet,
					ExpectedTTL:   watch.ExpectedTTL,
					Targets:       targets,
				})
				if err != nil && !errors.Is(err, context.Canceled) {
					errCh <- fmt.Errorf("observed state worker stopped: %w", err)
				}
			}(workerID, watch)
		}
		if cfg.ObservedStateHexShieldApplicationRecords {
			workerID := fmt.Sprintf("observed-state-hexshield-app-records-%s-%d", hostname, os.Getpid())
			go func() {
				err := srv.RunHexShieldApplicationRecordObservedStateWorker(runtimeCtx, api.ObservedStateWorkerConfig{
					WorkerID:     workerID,
					PollInterval: time.Duration(cfg.ObservedStatePollIntervalMS) * time.Millisecond,
					Timeout:      time.Duration(cfg.ObservedStateTimeoutMS) * time.Millisecond,
					Targets:      targets,
				})
				if err != nil && !errors.Is(err, context.Canceled) {
					errCh <- fmt.Errorf("HexShield application-record observed state worker stopped: %w", err)
				}
			}()
		}
		logger.Info("observed state worker enabled",
			"workers", len(watches),
			"hexshield_application_records", cfg.ObservedStateHexShieldApplicationRecords,
			"poll_interval_ms", cfg.ObservedStatePollIntervalMS,
			"timeout_ms", cfg.ObservedStateTimeoutMS,
			"targets", len(targets))
	}
	go func() {
		logger.Info("starting hexdns manager api", "listen_addr", httpServer.Addr, "version", cfg.Version, "tls_enabled", cfg.TLSEnabled)
		if cfg.TLSEnabled {
			errCh <- httpServer.ListenAndServeTLS("", "")
			return
		}
		errCh <- httpServer.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	shutdownRequested := false
	for !shutdownRequested {
		select {
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				logger.Info("TLS certificate and client trust reload requested")
				if clientCAReloader != nil {
					if err := clientCAReloader.Reload(); err != nil {
						logger.Warn("TLS client CA reload failed; retaining current client trust", "error", err)
					} else {
						logger.Info("TLS client CA reloaded")
					}
				}
				if certificateReloader != nil {
					// The callback is installed above and retains the last valid pair
					// when a trust-plane replacement is malformed or incomplete.
					if err := certificateReloader.Reload(); err != nil {
						logger.Warn("TLS certificate reload failed; retaining current certificate", "error", err)
					} else {
						logger.Info("TLS certificate reloaded")
					}
				}
				if reloadable, ok := dnsProvider.(interface{ ReloadTLS() error }); ok {
					if err := reloadable.ReloadTLS(); err != nil {
						logger.Warn("PowerDNS TLS reload failed; retaining current client", "error", err)
					} else {
						logger.Info("PowerDNS TLS client reloaded")
					}
				}
				continue
			}
			logger.Info("shutdown requested", "signal", sig.String())
			shutdownRequested = true
		case err := <-errCh:
			if !errors.Is(err, http.ErrServerClosed) {
				logger.Error("server stopped unexpectedly", "error", err)
				os.Exit(1)
			}
			shutdownRequested = true
		}
	}
	runtimeCancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
}

func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func buildLogger(cfg config.Config) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}

func observabilityConfig(cfg config.Config) observability.Config {
	return observability.Config{
		Enabled:                cfg.MetricsEnabled,
		Path:                   cfg.MetricsPath,
		RequireAuth:            cfg.MetricsRequireAuth,
		BindLocalOnly:          cfg.MetricsBindLocalOnly,
		IncludeHighCardinality: cfg.MetricsIncludeHighCardinality,
	}
}

func passwordPolicyConfig(cfg config.Config) security.PasswordPolicy {
	return security.PasswordPolicy{
		MinLength:     cfg.PasswordMinLength,
		RequireUpper:  cfg.PasswordRequireUpper,
		RequireLower:  cfg.PasswordRequireLower,
		RequireDigit:  cfg.PasswordRequireDigit,
		RequireSymbol: cfg.PasswordRequireSymbol,
		BlockUsername: cfg.PasswordBlockUsername,
		MaxAgeDays:    cfg.PasswordMaxAgeDays,
		HistoryCount:  cfg.PasswordHistoryCount,
		Mode:          cfg.PasswordPolicyMode,
	}
}

func buildPKIManager(cfg config.Config) (*pki.Manager, error) {
	ttl := time.Duration(cfg.NodeCertTTLHours) * time.Hour
	renewBefore := time.Duration(cfg.NodeCertRenewBeforeHours) * time.Hour
	return pki.New(pki.Config{
		Mode:          cfg.PKIMode,
		CACertFile:    cfg.PKICACertFile,
		CAKeyFile:     cfg.PKICAKeyFile,
		DevAutoCreate: cfg.PKIDevAutoCreate,
		NodeCertTTL:   ttl,
		RenewBefore:   renewBefore,
	})
}

func buildDesiredStateSigner(cfg config.Config) (*signing.Signer, error) {
	return signing.New(signing.Config{
		Enabled:        cfg.DesiredStateSigningEnabled,
		PrivateKeyFile: cfg.DesiredStateSigningPrivateKeyFile,
		PublicKeyFile:  cfg.DesiredStateSigningPublicKeyFile,
		DevAutoCreate:  cfg.DesiredStateSigningDevAutoCreate,
	})
}

func buildSecureTransmissionSnapshotSigner(cfg config.Config) (*signing.Signer, error) {
	return signing.New(signing.Config{
		Enabled:        cfg.SecureTransmissionSnapshotSigningEnabled,
		PrivateKeyFile: cfg.SecureTransmissionSnapshotSigningPrivateKeyFile,
		PublicKeyFile:  cfg.SecureTransmissionSnapshotSigningPublicKeyFile,
		DevAutoCreate:  cfg.SecureTransmissionSnapshotSigningDevAutoCreate,
	})
}

func buildSecretsManager(cfg config.Config) (*secrets.Manager, error) {
	return secrets.New(secrets.Config{
		Mode:          cfg.SecretsEncryptionMode,
		KeyFile:       cfg.SecretsKeyFile,
		KeyID:         cfg.SecretsKeyID,
		DevAutoCreate: cfg.SecretsDevAutoCreate,
	})
}

func buildBackupEncryptionManager(cfg config.Config) (*secrets.Manager, error) {
	return secrets.New(secrets.Config{
		Mode:          cfg.BackupEncryptionMode,
		KeyFile:       cfg.BackupEncryptionKeyFile,
		KeyID:         "backup",
		DevAutoCreate: cfg.BackupEncryptionDevAutoCreate,
	})
}

func apiOIDCAuthenticator(authenticator *identity.OIDCAuthenticator) api.OIDCAuthenticator {
	if authenticator == nil {
		return nil
	}
	return authenticator
}

func apiLDAPAuthenticator(authenticator *identity.LDAPAuthenticator) api.LDAPAuthenticator {
	if authenticator == nil {
		return nil
	}
	return authenticator
}

func buildOIDCAuthenticator(cfg config.Config) (*identity.OIDCAuthenticator, error) {
	if !cfg.OIDCEnabled || !strings.EqualFold(strings.TrimSpace(cfg.IdentityProvider), "oidc") {
		return nil, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.OIDCCAFile != "" {
		if strings.TrimSpace(cfg.OIDCCAFile) != cfg.OIDCCAFile {
			return nil, errors.New("OIDC CA file path must not include surrounding whitespace")
		}
		pem, err := os.ReadFile(cfg.OIDCCAFile)
		if err != nil {
			return nil, fmt.Errorf("read OIDC CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("OIDC CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("OIDC JWKS redirects are not allowed")
		},
	}
	return identity.NewOIDCAuthenticator(identity.Config{
		Issuer:               cfg.OIDCIssuerURL,
		Audience:             cfg.OIDCAudience,
		AuthorizedParty:      cfg.OIDCAuthorizedParty,
		JWKSURL:              cfg.OIDCJWKSURL,
		UsernameClaim:        cfg.OIDCUsernameClaim,
		AllowInsecureHTTP:    cfg.OIDCAllowInsecureHTTP,
		RequiredACRValues:    cfg.OIDCRequiredACRValues,
		RequiredAMRValues:    cfg.OIDCRequiredAMRValues,
		MaxAuthenticationAge: time.Duration(cfg.OIDCMaxAuthenticationAgeSeconds) * time.Second,
		HTTPClient:           client,
	})
}

func buildLDAPAuthenticator(cfg config.Config) (*identity.LDAPAuthenticator, error) {
	if !cfg.LDAPEnabled || !strings.EqualFold(strings.TrimSpace(cfg.IdentityProvider), "ldap") {
		return nil, nil
	}
	return identity.NewLDAPAuthenticator(identity.LDAPConfig{
		URL:            cfg.LDAPURL,
		UserDNTemplate: cfg.LDAPUserDNTemplate,
		StartTLS:       cfg.LDAPStartTLS,
		Timeout:        time.Duration(cfg.LDAPTimeoutSeconds) * time.Second,
	})
}

func buildTLSConfig(cfg config.Config) (*tls.Config, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSClientCAFile != "" {
		data, err := os.ReadFile(cfg.TLSClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("could not parse TLS client CA file")
		}
		tlsConfig.ClientCAs = pool
	}
	if cfg.TLSRequireClientCertForAgent {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	} else if cfg.TLSClientCAFile != "" {
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return tlsConfig, nil
}

func runMigrate(ctx context.Context, pgStore *store.PostgresStore, migrationsDir string) error {
	applied, err := migrate.Up(ctx, pgStore.DB(), migrationsDir)
	if err != nil {
		return err
	}
	for _, migration := range applied {
		fmt.Printf("applied %s (%s)\n", migration.Version, migration.Path)
	}
	if len(applied) == 0 {
		fmt.Println("migrations already up to date")
	}
	return nil
}

func buildDNSProvider(cfg config.Config) (dns.Provider, error) {
	switch cfg.DNSProvider {
	case "", "mock":
		return dns.NewMockProvider(nil), nil
	case "powerdns":
		timeout, err := time.ParseDuration(cfg.PowerDNSHTTPTimeout)
		if err != nil {
			return nil, err
		}
		return dns.NewPowerDNSProvider(dns.PowerDNSConfig{
			APIURL:         cfg.PowerDNSAPIURL,
			APIKey:         cfg.PowerDNSAPIKey,
			ServerID:       cfg.PowerDNSServerID,
			Timeout:        timeout,
			CAFile:         cfg.PowerDNSCAFile,
			ClientCertFile: cfg.PowerDNSClientCertFile,
			ClientKeyFile:  cfg.PowerDNSClientKeyFile,
			TLSServerName:  cfg.PowerDNSTLSServerName,
		}, nil)
	default:
		return nil, fmt.Errorf("unsupported DNS provider %q", cfg.DNSProvider)
	}
}
