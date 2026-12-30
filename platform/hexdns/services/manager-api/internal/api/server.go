package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/dnsprobe"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/telemetry"
	"hexdns.local/manager-api/internal/validation"
	"hexdns.local/manager-api/internal/workflow"
)

type ServerConfig struct {
	Version                                           string
	Store                                             store.Store
	DNSProvider                                       dns.Provider
	Logger                                            *slog.Logger
	AllowDirectDNSApply                               bool
	EnableZoneChangeSets                              bool
	AutoApproveLowRisk                                bool
	EnableWorkflowDNSExecution                        bool
	RequiredApprovalsLow                              int
	RequiredApprovalsMedium                           int
	RequiredApprovalsHigh                             int
	RequiredApprovalsCritical                         int
	MaxChangeItems                                    int
	BlockStaleDiffExecution                           bool
	EnableWorkflowScheduler                           bool
	EnableWorkflowRollback                            bool
	EnableResolverCacheInvalidation                   bool
	PKIManager                                        *pki.Manager
	DesiredStateSigner                                *signing.Signer
	SecureTransmissionSnapshotSigner                  *signing.Signer
	SecureTransmissionSnapshotClientCertificateSHA256 []string
	SecureTransmissionSnapshotV2SecurityApproved      bool
	DesiredStateExpiryEnforced                        bool
	DesiredStateMaxAge                                time.Duration
	DesiredStateEnvironment                           string
	RequireAgentZoneDeliveryFences                    bool
	EnableAgentZoneRecordSets                         bool
	TLSRequireClientCertForAgent                      bool
	NodeCredentialTTL                                 time.Duration
	NodeCredentialRotationOverlap                     time.Duration
	NodeCertificateOverlap                            time.Duration
	EnableRestore                                     bool
	RestoreRequireConfirmation                        bool
	BackupDir                                         string
	SupportBundleDir                                  string
	BackupRetentionDays                               int
	SupportBundleRetentionDays                        int
	Metrics                                           observability.Config
	DNSTelemetry                                      *telemetry.Service
	EnableTopologyApply                               bool
	EnableProductionTopologyApply                     bool
	RequireDeploymentPlanForTopologyApply             bool
	RequireBackupBeforeTopologyApply                  bool
	RequireAcceptanceForDeployment                    bool
	ReplicationCheckTimeout                           time.Duration
	ReplicationLagWarning                             time.Duration
	EnableReplicationChecks                           bool
	TSIGRotationDays                                  int
	TSIGRotationOverlapHours                          int
	EnableTSIGAutoRotation                            bool
	SecretsManager                                    *secrets.Manager
	SecretsRequireTSIGEncryption                      bool
	ReplicationLagCritical                            time.Duration
	ReplicationSLOEnabled                             bool
	PasswordPolicy                                    security.PasswordPolicy
	LoginMaxFailedAttempts                            int
	LoginLockoutDuration                              time.Duration
	SessionTTL                                        time.Duration
	SessionIdleTimeout                                time.Duration
	SessionAbsoluteTimeout                            time.Duration
	ActionAuthenticationMaxAge                        time.Duration
	APITokenDefaultTTL                                time.Duration
	APITokenMaxTTL                                    time.Duration
	APITokenInactivityTTL                             time.Duration
	APITokenRotationWarning                           time.Duration
	BreakGlassEnabled                                 bool
	BreakGlassRequireLocal                            bool
	BreakGlassTTL                                     time.Duration
	BackupEncryptionMode                              string
	BackupRequireEncryption                           bool
	BackupEncryptionKeyFile                           string
	BackupEncryptionManager                           *secrets.Manager
	IdentityProvider                                  string
	LDAPEnabled                                       bool
	LDAPAuthenticator                                 LDAPAuthenticator
	OIDCEnabled                                       bool
	OIDCAuthenticator                                 OIDCAuthenticator
	MFAEnabled                                        bool
	MFARequiredForAdmins                              bool
	AuditAnchorDir                                    string
	DNSSECEnabled                                     bool
	SecureDNSEnabled                                  bool
	DNSProbeServer                                    string
	DNSProbePort                                      int
	DNSProbeProtocol                                  string
	DNSProbeTimeout                                   time.Duration
	ACMEDNS01AuthoritativeServer                      string
	ACMEDNS01AuthoritativePort                        int
	ACMEDNS01AuthoritativeProtocol                    string
	ACMEDNS01AuthoritativeTimeout                     time.Duration
	ACMEDNS01RequireAuthoritative                     bool
	CORSEnabled                                       bool
	CORSAllowedOrigins                                []string
}

type Server struct {
	version                                           string
	store                                             store.Store
	dnsProvider                                       dns.Provider
	logger                                            *slog.Logger
	mux                                               *http.ServeMux
	allowDirectDNSApply                               bool
	enableZoneChangeSets                              bool
	autoApproveLowRisk                                bool
	enableWorkflowDNSExecution                        bool
	approvalPolicy                                    workflow.ApprovalPolicy
	maxChangeItems                                    int
	blockStaleDiffExecution                           bool
	enableWorkflowScheduler                           bool
	enableWorkflowRollback                            bool
	enableResolverCacheInvalidation                   bool
	pkiManager                                        *pki.Manager
	desiredStateSigner                                *signing.Signer
	secureTransmissionSnapshotSigner                  *signing.Signer
	snapshotClock                                     func() time.Time
	secureTransmissionSnapshotClientCertificateSHA256 map[string]struct{}
	secureTransmissionSnapshotV2SecurityApproved      bool
	desiredStateExpiryEnforced                        bool
	desiredStateMaxAge                                time.Duration
	desiredStateEnvironment                           string
	requireAgentZoneDeliveryFences                    bool
	enableAgentZoneRecordSets                         bool
	tlsRequireClientCertForAgent                      bool
	nodeCredentialTTL                                 time.Duration
	nodeCredentialRotationOverlap                     time.Duration
	nodeCertificateOverlap                            time.Duration
	enableRestore                                     bool
	restoreRequireConfirmation                        bool
	backupDir                                         string
	supportBundleDir                                  string
	backupRetentionDays                               int
	supportBundleRetentionDays                        int
	metrics                                           *observability.Recorder
	metricsConfig                                     observability.Config
	dnsTelemetry                                      *telemetry.Service
	enableTopologyApply                               bool
	enableProductionTopologyApply                     bool
	requireDeploymentPlanForTopologyApply             bool
	requireBackupBeforeTopologyApply                  bool
	requireAcceptanceForDeployment                    bool
	replicationCheckTimeout                           time.Duration
	replicationLagWarning                             time.Duration
	enableReplicationChecks                           bool
	tsigRotationDays                                  int
	tsigRotationOverlapHours                          int
	enableTSIGAutoRotation                            bool
	secretsManager                                    *secrets.Manager
	secretsRequireTSIGEncryption                      bool
	replicationLagCritical                            time.Duration
	replicationSLOEnabled                             bool
	passwordPolicy                                    security.PasswordPolicy
	loginMaxFailedAttempts                            int
	loginLockoutDuration                              time.Duration
	sessionTTL                                        time.Duration
	sessionIdleTimeout                                time.Duration
	sessionAbsoluteTimeout                            time.Duration
	actionAuthenticationMaxAge                        time.Duration
	apiTokenDefaultTTL                                time.Duration
	apiTokenMaxTTL                                    time.Duration
	apiTokenInactivityTTL                             time.Duration
	apiTokenRotationWarning                           time.Duration
	breakGlassEnabled                                 bool
	breakGlassRequireLocal                            bool
	breakGlassTTL                                     time.Duration
	breakGlassActive                                  bool
	breakGlassActivatedBy                             string
	breakGlassActivatedAt                             time.Time
	breakGlassExpiresAt                               time.Time
	backupEncryptionMode                              string
	backupRequireEncryption                           bool
	backupEncryptionKeyFile                           string
	backupEncryptionManager                           *secrets.Manager
	identityProvider                                  string
	ldapEnabled                                       bool
	ldapAuthenticator                                 LDAPAuthenticator
	oidcEnabled                                       bool
	oidcAuthenticator                                 OIDCAuthenticator
	mfaEnabled                                        bool
	mfaRequiredForAdmins                              bool
	auditAnchorDir                                    string
	dnssecEnabled                                     bool
	secureDNSEnabled                                  bool
	dnsProbeServer                                    string
	dnsProbePort                                      int
	dnsProbeProtocol                                  string
	dnsProbeTimeout                                   time.Duration
	acmeDNS01AuthoritativeServer                      string
	acmeDNS01AuthoritativePort                        int
	acmeDNS01AuthoritativeProtocol                    string
	acmeDNS01AuthoritativeTimeout                     time.Duration
	acmeDNS01RequireAuthoritative                     bool
	acmeDNS01Probe                                    func(context.Context, dnsprobe.Probe) dnsprobe.Result
	corsEnabled                                       bool
	corsAllowedOrigins                                map[string]struct{}
	identityProviders                                 []security.IdentityProvider
	agentLeaseClock                                   *agentLeaseClock
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	approvalPolicy := workflow.ApprovalPolicy{
		Low:      cfg.RequiredApprovalsLow,
		Medium:   cfg.RequiredApprovalsMedium,
		High:     cfg.RequiredApprovalsHigh,
		Critical: cfg.RequiredApprovalsCritical,
	}
	approvalPolicy = workflow.NormalizeApprovalPolicy(approvalPolicy)
	maxChangeItems := cfg.MaxChangeItems
	if maxChangeItems <= 0 {
		maxChangeItems = 10
	}
	desiredStateMaxAge := cfg.DesiredStateMaxAge
	if desiredStateMaxAge <= 0 {
		desiredStateMaxAge = 24 * time.Hour
	}
	desiredStateEnvironment := strings.TrimSpace(cfg.DesiredStateEnvironment)
	if desiredStateEnvironment == "" {
		desiredStateEnvironment = models.NodeDesiredStateEnvironmentLab
	}
	replicationCheckTimeout := cfg.ReplicationCheckTimeout
	if replicationCheckTimeout <= 0 {
		replicationCheckTimeout = 5 * time.Second
	}
	replicationLagWarning := cfg.ReplicationLagWarning
	if replicationLagWarning <= 0 {
		replicationLagWarning = 300 * time.Second
	}
	replicationLagCritical := cfg.ReplicationLagCritical
	if replicationLagCritical <= 0 {
		replicationLagCritical = 900 * time.Second
	}
	tsigRotationDays := cfg.TSIGRotationDays
	if tsigRotationDays <= 0 {
		tsigRotationDays = 90
	}
	tsigRotationOverlapHours := cfg.TSIGRotationOverlapHours
	if tsigRotationOverlapHours <= 0 {
		tsigRotationOverlapHours = 24
	}
	sessionTTL := cfg.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = 8 * time.Hour
	}
	supportBundleRetentionDays := cfg.SupportBundleRetentionDays
	if supportBundleRetentionDays <= 0 {
		supportBundleRetentionDays = 7
	}
	actionAuthenticationMaxAge := cfg.ActionAuthenticationMaxAge
	if actionAuthenticationMaxAge <= 0 || actionAuthenticationMaxAge > 24*time.Hour {
		actionAuthenticationMaxAge = 5 * time.Minute
	}
	apiTokenDefaultTTL := cfg.APITokenDefaultTTL
	if apiTokenDefaultTTL <= 0 {
		apiTokenDefaultTTL = 90 * 24 * time.Hour
	}
	apiTokenMaxTTL := cfg.APITokenMaxTTL
	if apiTokenMaxTTL <= 0 {
		apiTokenMaxTTL = 365 * 24 * time.Hour
	}
	breakGlassTTL := cfg.BreakGlassTTL
	if breakGlassTTL <= 0 {
		breakGlassTTL = 30 * time.Minute
	}
	dnsProbeTimeout := cfg.DNSProbeTimeout
	if dnsProbeTimeout <= 0 {
		dnsProbeTimeout = 2 * time.Second
	}
	dnsProbePort := cfg.DNSProbePort
	if dnsProbePort <= 0 {
		dnsProbePort = 53
	}
	dnsProbeProtocol := strings.ToLower(strings.TrimSpace(cfg.DNSProbeProtocol))
	if dnsProbeProtocol == "" {
		dnsProbeProtocol = "udp"
	}
	dnsProbeServer := strings.TrimSpace(cfg.DNSProbeServer)
	if dnsProbeServer == "" {
		dnsProbeServer = "dnsdist"
	}
	acmeDNS01AuthoritativeServer := cfg.ACMEDNS01AuthoritativeServer
	acmeDNS01AuthoritativePort := cfg.ACMEDNS01AuthoritativePort
	if acmeDNS01AuthoritativePort == 0 {
		acmeDNS01AuthoritativePort = 53
	}
	acmeDNS01AuthoritativeProtocol := cfg.ACMEDNS01AuthoritativeProtocol
	if acmeDNS01AuthoritativeProtocol == "" {
		acmeDNS01AuthoritativeProtocol = "udp"
	}
	acmeDNS01AuthoritativeTimeout := cfg.ACMEDNS01AuthoritativeTimeout
	if acmeDNS01AuthoritativeTimeout == 0 {
		acmeDNS01AuthoritativeTimeout = 2 * time.Second
	}
	agentLeaseClock := newAgentLeaseClock(systemAgentLeaseClockSample, agentLeaseMaxClockDrift)
	_, _ = agentLeaseClock.Now()

	s := &Server{
		version:                          cfg.Version,
		store:                            cfg.Store,
		dnsProvider:                      cfg.DNSProvider,
		logger:                           cfg.Logger,
		mux:                              http.NewServeMux(),
		allowDirectDNSApply:              cfg.AllowDirectDNSApply,
		enableZoneChangeSets:             cfg.EnableZoneChangeSets,
		autoApproveLowRisk:               cfg.AutoApproveLowRisk,
		enableWorkflowDNSExecution:       cfg.EnableWorkflowDNSExecution,
		approvalPolicy:                   approvalPolicy,
		maxChangeItems:                   maxChangeItems,
		blockStaleDiffExecution:          cfg.BlockStaleDiffExecution,
		enableWorkflowScheduler:          cfg.EnableWorkflowScheduler,
		enableWorkflowRollback:           cfg.EnableWorkflowRollback,
		enableResolverCacheInvalidation:  cfg.EnableResolverCacheInvalidation,
		pkiManager:                       cfg.PKIManager,
		desiredStateSigner:               cfg.DesiredStateSigner,
		secureTransmissionSnapshotSigner: cfg.SecureTransmissionSnapshotSigner,
		secureTransmissionSnapshotClientCertificateSHA256: secureTransmissionFingerprintSet(cfg.SecureTransmissionSnapshotClientCertificateSHA256),
		secureTransmissionSnapshotV2SecurityApproved:      cfg.SecureTransmissionSnapshotV2SecurityApproved,
		desiredStateExpiryEnforced:                        cfg.DesiredStateExpiryEnforced,
		desiredStateMaxAge:                                desiredStateMaxAge,
		desiredStateEnvironment:                           desiredStateEnvironment,
		requireAgentZoneDeliveryFences:                    cfg.RequireAgentZoneDeliveryFences,
		enableAgentZoneRecordSets:                         cfg.EnableAgentZoneRecordSets,
		tlsRequireClientCertForAgent:                      cfg.TLSRequireClientCertForAgent,
		nodeCredentialTTL:                                 cfg.NodeCredentialTTL,
		nodeCredentialRotationOverlap:                     cfg.NodeCredentialRotationOverlap,
		nodeCertificateOverlap:                            cfg.NodeCertificateOverlap,
		enableRestore:                                     cfg.EnableRestore,
		restoreRequireConfirmation:                        cfg.RestoreRequireConfirmation,
		backupDir:                                         cfg.BackupDir,
		supportBundleDir:                                  cfg.SupportBundleDir,
		backupRetentionDays:                               cfg.BackupRetentionDays,
		supportBundleRetentionDays:                        supportBundleRetentionDays,
		dnsTelemetry:                                      cfg.DNSTelemetry,
		enableTopologyApply:                               cfg.EnableTopologyApply,
		enableProductionTopologyApply:                     cfg.EnableProductionTopologyApply,
		requireDeploymentPlanForTopologyApply:             cfg.RequireDeploymentPlanForTopologyApply,
		requireBackupBeforeTopologyApply:                  cfg.RequireBackupBeforeTopologyApply,
		requireAcceptanceForDeployment:                    cfg.RequireAcceptanceForDeployment,
		replicationCheckTimeout:                           replicationCheckTimeout,
		replicationLagWarning:                             replicationLagWarning,
		enableReplicationChecks:                           cfg.EnableReplicationChecks,
		tsigRotationDays:                                  tsigRotationDays,
		tsigRotationOverlapHours:                          tsigRotationOverlapHours,
		enableTSIGAutoRotation:                            cfg.EnableTSIGAutoRotation,
		secretsManager:                                    cfg.SecretsManager,
		secretsRequireTSIGEncryption:                      cfg.SecretsRequireTSIGEncryption,
		replicationLagCritical:                            replicationLagCritical,
		replicationSLOEnabled:                             cfg.ReplicationSLOEnabled,
		passwordPolicy:                                    cfg.PasswordPolicy.Normalize(),
		loginMaxFailedAttempts:                            positiveOrDefault(cfg.LoginMaxFailedAttempts, 5),
		loginLockoutDuration:                              positiveDurationOrDefault(cfg.LoginLockoutDuration, 15*time.Minute),
		sessionTTL:                                        sessionTTL,
		sessionIdleTimeout:                                positiveDurationOrDefault(cfg.SessionIdleTimeout, time.Hour),
		sessionAbsoluteTimeout:                            positiveDurationOrDefault(cfg.SessionAbsoluteTimeout, 12*time.Hour),
		actionAuthenticationMaxAge:                        actionAuthenticationMaxAge,
		apiTokenDefaultTTL:                                apiTokenDefaultTTL,
		apiTokenMaxTTL:                                    apiTokenMaxTTL,
		apiTokenInactivityTTL:                             positiveDurationOrDefault(cfg.APITokenInactivityTTL, 90*24*time.Hour),
		apiTokenRotationWarning:                           positiveDurationOrDefault(cfg.APITokenRotationWarning, 14*24*time.Hour),
		breakGlassEnabled:                                 cfg.BreakGlassEnabled,
		breakGlassRequireLocal:                            cfg.BreakGlassRequireLocal,
		breakGlassTTL:                                     breakGlassTTL,
		backupEncryptionMode:                              cfg.BackupEncryptionMode,
		backupRequireEncryption:                           cfg.BackupRequireEncryption,
		backupEncryptionKeyFile:                           cfg.BackupEncryptionKeyFile,
		backupEncryptionManager:                           cfg.BackupEncryptionManager,
		identityProvider:                                  strings.TrimSpace(cfg.IdentityProvider),
		ldapEnabled:                                       cfg.LDAPEnabled,
		ldapAuthenticator:                                 cfg.LDAPAuthenticator,
		oidcEnabled:                                       cfg.OIDCEnabled,
		oidcAuthenticator:                                 cfg.OIDCAuthenticator,
		mfaEnabled:                                        cfg.MFAEnabled,
		mfaRequiredForAdmins:                              cfg.MFARequiredForAdmins,
		auditAnchorDir:                                    cfg.AuditAnchorDir,
		dnssecEnabled:                                     cfg.DNSSECEnabled,
		secureDNSEnabled:                                  cfg.SecureDNSEnabled,
		dnsProbeServer:                                    dnsProbeServer,
		dnsProbePort:                                      dnsProbePort,
		dnsProbeProtocol:                                  dnsProbeProtocol,
		dnsProbeTimeout:                                   dnsProbeTimeout,
		acmeDNS01AuthoritativeServer:                      acmeDNS01AuthoritativeServer,
		acmeDNS01AuthoritativePort:                        acmeDNS01AuthoritativePort,
		acmeDNS01AuthoritativeProtocol:                    acmeDNS01AuthoritativeProtocol,
		acmeDNS01AuthoritativeTimeout:                     acmeDNS01AuthoritativeTimeout,
		acmeDNS01RequireAuthoritative:                     cfg.ACMEDNS01RequireAuthoritative,
		acmeDNS01Probe:                                    dnsprobe.Run,
		corsEnabled:                                       cfg.CORSEnabled,
		corsAllowedOrigins:                                allowedOriginSet(cfg.CORSAllowedOrigins),
		agentLeaseClock:                                   agentLeaseClock,
	}
	if s.identityProvider == "" {
		s.identityProvider = "local"
	}
	s.identityProviders = security.DefaultIdentityProviders(s.identityProvider, s.ldapEnabled, s.oidcEnabled)
	if s.ldapAuthenticator != nil {
		for index := range s.identityProviders {
			if s.identityProviders[index].Type == "ldap" {
				s.identityProviders[index].Enabled = true
				s.identityProviders[index].Status = "active"
				s.identityProviders[index].LDAPURL = s.ldapAuthenticator.ConfiguredURL()
				s.identityProviders[index].Warning = "runtime LDAP accepts external simple binds and maps account names to existing active HexDNS users; HexDNS database roles remain authoritative"
			}
		}
	}
	if s.oidcAuthenticator != nil {
		for index := range s.identityProviders {
			if s.identityProviders[index].Type == "oidc" {
				s.identityProviders[index].Enabled = true
				s.identityProviders[index].Status = "active"
				s.identityProviders[index].Warning = "runtime OIDC accepts signed access tokens and maps preferred usernames to existing active HexDNS users; HexDNS database roles remain authoritative"
			}
		}
	}
	if s.dnsProvider == nil {
		s.dnsProvider = dns.NewMockProvider(nil)
	}
	if cfg.Metrics.Path == "" {
		cfg.Metrics.Path = "/metrics"
		cfg.Metrics.Enabled = true
	}
	s.metrics = observability.NewRecorder()
	s.metricsConfig = cfg.Metrics
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	handler := s.baseMiddleware(s.mux)
	if s.corsEnabled {
		handler = s.corsMiddleware(handler)
	}
	if s.metricsConfig.Enabled && s.metrics != nil {
		handler = s.metrics.Middleware(handler)
	}
	return handler
}

func allowedOriginSet(origins []string) map[string]struct{} {
	result := map[string]struct{}{}
	for _, origin := range origins {
		trimmed := strings.TrimSpace(origin)
		if trimmed != "" {
			result[trimmed] = struct{}{}
		}
	}
	return result
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if _, ok := s.corsAllowedOrigins[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type,Idempotency-Key,X-Request-ID")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /readyz", s.readyz)
	s.mux.HandleFunc("GET /api/v1/version", s.versionInfo)
	if s.metricsConfig.Enabled {
		if s.metricsConfig.RequireAuth {
			s.mux.HandleFunc("GET "+s.metricsConfig.Path, s.requirePermission(rbac.PermissionOpsRead, s.metricsHandler))
		} else {
			s.mux.HandleFunc("GET "+s.metricsConfig.Path, s.metricsHandler)
		}
	}
	s.mux.HandleFunc("POST /api/v1/auth/bootstrap", s.bootstrap)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.login)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(s.logout))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.me))
	s.mux.HandleFunc("POST /api/v1/auth/api-tokens", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.createAPIToken)))
	s.mux.HandleFunc("GET /api/v1/auth/api-tokens", s.requirePermission(rbac.PermissionSecurityRead, s.listAPITokens))
	s.mux.HandleFunc("POST /api/v1/auth/api-tokens/{id}/rotate", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.rotateAPIToken)))
	s.mux.HandleFunc("POST /api/v1/auth/api-tokens/{id}/revoke", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.revokeAPIToken)))
	s.mux.HandleFunc("DELETE /api/v1/auth/api-tokens/{id}", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.revokeAPIToken)))
	s.mux.HandleFunc("POST /api/v1/auth/change-password", s.requireAuth(s.requireHumanActionAuthentication(s.changePassword)))
	s.mux.HandleFunc("GET /api/v1/security/password-policy", s.requirePermission(rbac.PermissionSecurityRead, s.getPasswordPolicy))
	s.mux.HandleFunc("PATCH /api/v1/security/password-policy", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.updatePasswordPolicy)))
	s.mux.HandleFunc("GET /api/v1/security/users", s.requirePermission(rbac.PermissionSecurityRead, s.listSecurityUsers))
	s.mux.HandleFunc("POST /api/v1/security/users", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.createSecurityUser)))
	s.mux.HandleFunc("GET /api/v1/security/users/{id}", s.requirePermission(rbac.PermissionSecurityRead, s.getSecurityUser))
	s.mux.HandleFunc("PATCH /api/v1/security/users/{id}", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.updateSecurityUser)))
	s.mux.HandleFunc("PUT /api/v1/security/users/{id}/roles", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.replaceSecurityUserRoles)))
	s.mux.HandleFunc("POST /api/v1/security/users/{id}/enable", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.enableSecurityUser)))
	s.mux.HandleFunc("POST /api/v1/security/users/{id}/disable", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.disableSecurityUser)))
	s.mux.HandleFunc("POST /api/v1/security/users/{id}/reset-password", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.resetUserPassword)))
	s.mux.HandleFunc("POST /api/v1/security/users/{id}/unlock", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.unlockUser)))
	s.mux.HandleFunc("GET /api/v1/security/roles", s.requirePermission(rbac.PermissionSecurityRead, s.listSecurityRoles))
	s.mux.HandleFunc("GET /api/v1/security/sessions", s.requirePermission(rbac.PermissionSecurityRead, s.listSessions))
	s.mux.HandleFunc("DELETE /api/v1/security/sessions/{id}", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.revokeSession)))
	s.mux.HandleFunc("GET /api/v1/security/mfa", s.requirePermission(rbac.PermissionSecurityRead, s.requireHumanPrincipal(s.listMFA)))
	s.mux.HandleFunc("POST /api/v1/security/mfa/totp/enroll", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.enrollTOTP)))
	s.mux.HandleFunc("POST /api/v1/security/mfa/totp/verify", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.verifyTOTP)))
	s.mux.HandleFunc("GET /api/v1/security/auth-events", s.requirePermission(rbac.PermissionSecurityRead, s.listAuthEvents))
	s.mux.HandleFunc("GET /api/v1/security/api-token-report", s.requirePermission(rbac.PermissionSecurityRead, s.apiTokenReport))
	s.mux.HandleFunc("GET /api/v1/security/identity/providers", s.requirePermission(rbac.PermissionSecurityRead, s.listIdentityProviders))
	s.mux.HandleFunc("POST /api/v1/security/identity/providers", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.createIdentityProvider)))
	s.mux.HandleFunc("POST /api/v1/security/identity/providers/{id}/test", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.testIdentityProvider)))
	s.mux.HandleFunc("POST /api/v1/security/identity/group-mapping/validate", s.requirePermission(rbac.PermissionSecurityRead, s.validateGroupMapping))
	s.mux.HandleFunc("GET /api/v1/security/identity/oidc-bindings", s.requirePermission(rbac.PermissionSecurityRead, s.listOIDCIdentityBindings))
	s.mux.HandleFunc("POST /api/v1/security/identity/oidc-bindings", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.createOIDCIdentityBinding)))
	s.mux.HandleFunc("POST /api/v1/security/identity/oidc-bindings/{id}/revoke", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.revokeOIDCIdentityBinding)))
	s.mux.HandleFunc("POST /api/v1/security/break-glass/activate", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.activateBreakGlass)))
	s.mux.HandleFunc("POST /api/v1/security/break-glass/deactivate", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.deactivateBreakGlass)))
	s.mux.HandleFunc("GET /api/v1/security/break-glass/status", s.requirePermission(rbac.PermissionSecurityRead, s.breakGlassStatus))
	s.mux.HandleFunc("GET /api/v1/security/compliance/summary", s.requirePermission(rbac.PermissionSecurityRead, s.complianceSummary))
	s.mux.HandleFunc("POST /api/v1/security/compliance/report", s.requirePermission(rbac.PermissionSecurityWrite, s.requireHumanPrincipal(s.complianceReport)))
	s.mux.HandleFunc("POST /api/v1/audit/integrity/verify", s.requirePermission(rbac.PermissionAuditRead, s.requireHumanPrincipal(s.verifyAuditIntegrity)))
	s.mux.HandleFunc("GET /api/v1/audit/integrity/status", s.requirePermission(rbac.PermissionAuditRead, s.auditIntegrityStatus))
	s.mux.HandleFunc("GET /api/v1/audit/export", s.requirePermission(rbac.PermissionAuditRead, s.auditExport))
	s.mux.HandleFunc("POST /api/v1/audit/export", s.requirePermission(rbac.PermissionAuditRead, s.requireHumanPrincipal(s.auditExportJSONL)))
	s.mux.HandleFunc("POST /api/v1/audit/anchor", s.requirePermission(rbac.PermissionAuditRead, s.requireHumanPrincipal(s.anchorAuditExport)))
	s.mux.HandleFunc("GET /api/v1/audit/anchors", s.requirePermission(rbac.PermissionAuditRead, s.listAuditAnchors))
	s.mux.HandleFunc("POST /api/v1/nodes/enrollment-tokens", s.requirePermission(rbac.PermissionNodesEnroll, s.requireHumanPrincipal(s.createNodeEnrollmentToken)))
	s.mux.HandleFunc("GET /api/v1/nodes/enrollment-tokens", s.requirePermission(rbac.PermissionNodesRead, s.listNodeEnrollmentTokens))
	s.mux.HandleFunc("DELETE /api/v1/nodes/enrollment-tokens/{id}", s.requirePermission(rbac.PermissionNodesEnroll, s.requireHumanPrincipal(s.revokeNodeEnrollmentToken)))
	s.mux.HandleFunc("GET /api/v1/nodes", s.requirePermission(rbac.PermissionNodesRead, s.listNodes))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}", s.requirePermission(rbac.PermissionNodesRead, s.getNode))
	s.mux.HandleFunc("PATCH /api/v1/nodes/{id}", s.requirePermission(rbac.PermissionNodesWrite, s.requireHumanPrincipal(s.updateNode)))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/disable", s.requirePermission(rbac.PermissionNodesDisable, s.requireHumanPrincipal(s.disableNode)))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/certificates/overlaps", s.requirePermission(rbac.PermissionNodesRead, s.listNodeCertificateOverlaps))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/certificates/revoke", s.requirePermission(rbac.PermissionNodesWrite, s.requireHumanPrincipal(s.revokeNodeCertificateOverlap)))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/desired-state", s.requirePermission(rbac.PermissionNodesDesiredState, s.requireHumanPrincipal(s.setNodeDesiredState)))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/desired-state", s.requirePermission(rbac.PermissionNodesRead, s.getNodeDesiredState))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/desired-state-deliveries", s.requirePermission(rbac.PermissionNodesRead, s.listNodeDesiredStateDeliveries))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/desired-state-deliveries/{taskId}/disposition", s.requirePermission(rbac.PermissionNodesDesiredState, s.requireHumanPrincipal(s.dispositionNodeDesiredStateDelivery)))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/health", s.requirePermission(rbac.PermissionNodesHealthRead, s.getNodeHealth))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/config-applies", s.requirePermission(rbac.PermissionNodesHealthRead, s.listNodeConfigApplies))
	s.mux.HandleFunc("POST /api/v1/agent/enroll", s.enrollAgent)
	s.mux.HandleFunc("GET /api/v1/agent/desired-state", s.requireNodeAuth(s.agentDesiredState))
	s.mux.HandleFunc("POST /api/v1/agent/desired-state/claim", s.requireNodeAuth(s.agentDesiredStateClaim))
	s.mux.HandleFunc("POST /api/v1/agent/desired-state/claim/renew", s.requireNodeAuth(s.agentDesiredStateClaimRenew))
	s.mux.HandleFunc("POST /api/v1/agent/resolver-cache-invalidations/claim", s.requireNodeAuth(s.agentResolverCacheInvalidationClaim))
	s.mux.HandleFunc("POST /api/v1/agent/resolver-cache-invalidations/claim/renew", s.requireNodeAuth(s.agentResolverCacheInvalidationClaimRenew))
	s.mux.HandleFunc("POST /api/v1/agent/resolver-cache-invalidations/{id}/result", s.requireNodeAuth(s.agentResolverCacheInvalidationResult))
	s.mux.HandleFunc("POST /api/v1/agent/heartbeat", s.requireNodeAuth(s.agentHeartbeat))
	s.mux.HandleFunc("POST /api/v1/agent/preflight", s.requireNodeAuth(s.agentPreflight))
	s.mux.HandleFunc("POST /api/v1/agent/config-apply-result", s.requireNodeAuth(s.agentConfigApplyResult))
	s.mux.HandleFunc("POST /api/v1/agent/service-health", s.requireNodeAuth(s.agentServiceHealth))
	s.mux.HandleFunc("POST /api/v1/agent/credentials/rotate", s.requireNodeAuth(s.agentCredentialRotate))
	s.mux.HandleFunc("POST /api/v1/agent/certificates/renew", s.requireNodeAuth(s.agentCertificateRenew))
	s.mux.HandleFunc("GET /api/v1/zones", s.requirePermission(rbac.PermissionZonesRead, s.listZones))
	s.mux.HandleFunc("POST /api/v1/zones", s.requirePermission(rbac.PermissionZonesWrite, s.requireHumanPrincipal(s.createZone)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}", s.requirePermission(rbac.PermissionZonesRead, s.getZone))
	s.mux.HandleFunc("PATCH /api/v1/zones/{id}", s.requirePermission(rbac.PermissionZonesWrite, s.requireHumanPrincipal(s.updateZone)))
	s.mux.HandleFunc("DELETE /api/v1/zones/{id}", s.requirePermission(rbac.PermissionZonesWrite, s.requireHumanPrincipal(s.deleteZone)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/desired-state", s.requirePermission(rbac.PermissionRecordsRead, s.getZoneDesiredState))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/change-sets", s.requirePermission(rbac.PermissionRecordsWrite, s.requireHumanPrincipal(s.applyZoneChangeSet)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/provider-mutations", s.requirePermission(rbac.PermissionDNSExport, s.listZoneProviderMutations))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/resolver-cache-invalidations", s.requirePermission(rbac.PermissionRecordsRead, s.listZoneResolverCacheInvalidations))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/provider-mutations/{attemptId}/reconcile", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.reconcileZoneProviderMutation)))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/provider-mutations/{attemptId}/clear", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.clearZoneProviderMutation)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/dnssec", s.requirePermission(rbac.PermissionDNSPlan, s.getZoneDNSSEC))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/dnssec/plan", s.requirePermission(rbac.PermissionDNSPlan, s.planZoneDNSSEC))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/dnssec/enable", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.enableZoneDNSSEC)))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/dnssec/disable", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.disableZoneDNSSEC)))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/dnssec/validate", s.requirePermission(rbac.PermissionDNSPlan, s.validateZoneDNSSEC))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/dnssec/trust-anchor", s.requirePermission(rbac.PermissionDNSExport, s.getZoneDNSSECTrustAnchor))
	s.mux.HandleFunc("GET /api/v1/secure-dns/policies", s.requirePermission(rbac.PermissionDNSPlan, s.listSecureDNSPolicies))
	s.mux.HandleFunc("POST /api/v1/secure-dns/policies", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.createSecureDNSPolicy)))
	s.mux.HandleFunc("GET /api/v1/secure-dns/listeners", s.requirePermission(rbac.PermissionDNSPlan, s.listSecureDNSListeners))
	s.mux.HandleFunc("POST /api/v1/secure-dns/listeners", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.createSecureDNSListener)))
	s.mux.HandleFunc("POST /api/v1/secure-dns/listeners/{id}/validate", s.requirePermission(rbac.PermissionDNSPlan, s.validateSecureDNSListener))
	s.mux.HandleFunc("GET /api/v1/secure-dns/status", s.requirePermission(rbac.PermissionDNSPlan, s.getSecureDNSStatus))
	s.mux.HandleFunc("GET /api/v1/integrations/acme-dns01/capabilities", s.requirePermission(rbac.PermissionDNS01Read, s.acmeDNS01Capabilities))
	s.mux.HandleFunc("POST /api/v1/integrations/acme-dns01/present", s.requirePermission(rbac.PermissionDNS01Present, s.acmeDNS01Present))
	s.mux.HandleFunc("GET /api/v1/integrations/acme-dns01/status/{intentId}", s.requirePermission(rbac.PermissionDNS01Read, s.acmeDNS01Status))
	s.mux.HandleFunc("POST /api/v1/integrations/acme-dns01/cleanup", s.requirePermission(rbac.PermissionDNS01Cleanup, s.acmeDNS01Cleanup))
	s.mux.HandleFunc("POST /api/v1/integrations/acme-dns01/check", s.requirePermission(rbac.PermissionDNS01Check, s.acmeDNS01Check))
	s.mux.HandleFunc("POST /api/v1/integrations/acme-dns01/cleanup-stale", s.requirePermission(rbac.PermissionDNS01Cleanup, s.acmeDNS01CleanupStale))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/capabilities", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldCapabilities))
	s.mux.HandleFunc("POST /api/v1/integrations/hexshield/application-records", s.requirePermission(rbac.PermissionHexShieldApplicationRecordsWrite, s.hexShieldRequestApplicationRecord))
	s.mux.HandleFunc("POST /api/v1/integrations/hexshield/application-record-removals", s.requirePermission(rbac.PermissionHexShieldApplicationRecordsWrite, s.hexShieldRequestApplicationRecordRemoval))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/application-records/{changeId}", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldGetApplicationRecordChange))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldGetApplicationRecordDesiredState))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldGetApplicationRecordObservedState))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldGetAuthoritativeVerification))
	s.mux.HandleFunc("GET /api/v1/integrations/hexshield/application-records/{changeId}/tombstone", s.requirePermission(rbac.PermissionHexShieldRead, s.hexShieldGetApplicationRecordTombstone))
	s.mux.HandleFunc("GET /api/v1/integrations/securetransmission/snapshot", s.secureTransmissionSnapshotProviderHandler())
	s.mux.HandleFunc("GET /api/v1/integrations/secure-transmission/snapshot", s.secureTransmissionSnapshotProviderHandler())
	s.mux.HandleFunc("GET /api/v1/zones/{id}/records", s.requirePermission(rbac.PermissionRecordsRead, s.listZoneRecords))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/records", s.requirePermission(rbac.PermissionRecordsWrite, s.requireHumanPrincipal(s.createRecord)))
	s.mux.HandleFunc("PATCH /api/v1/records/{id}", s.requirePermission(rbac.PermissionRecordsWrite, s.requireHumanPrincipal(s.updateRecord)))
	s.mux.HandleFunc("DELETE /api/v1/records/{id}", s.requirePermission(rbac.PermissionRecordsWrite, s.requireHumanPrincipal(s.deleteRecord)))
	s.mux.HandleFunc("GET /api/v1/records/search", s.requirePermission(rbac.PermissionRecordsRead, s.searchRecords))
	s.mux.HandleFunc("GET /api/v1/search/records", s.requirePermission(rbac.PermissionRecordsRead, s.searchRecords))
	s.mux.HandleFunc("POST /api/v1/change-requests", s.requirePermission(rbac.PermissionRequestsWrite, s.requireHumanPrincipal(s.createChangeRequest)))
	s.mux.HandleFunc("GET /api/v1/change-requests", s.requirePermission(rbac.PermissionRequestsRead, s.listChangeRequests))
	s.mux.HandleFunc("GET /api/v1/change-requests/scheduled", s.requirePermission(rbac.PermissionRequestsRead, s.listScheduledChangeRequests))
	s.mux.HandleFunc("POST /api/v1/change-requests/run-due", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.runDueChangeRequests)))
	s.mux.HandleFunc("GET /api/v1/change-requests/{id}", s.requirePermission(rbac.PermissionRequestsRead, s.getChangeRequest))
	s.mux.HandleFunc("PATCH /api/v1/change-requests/{id}", s.requirePermission(rbac.PermissionRequestsWrite, s.requireHumanPrincipal(s.updateChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/submit", s.requirePermission(rbac.PermissionRequestsWrite, s.requireHumanPrincipal(s.submitChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/approve", s.requirePermission(rbac.PermissionApprovalsApprove, s.requireHumanPrincipal(s.approveChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/reject", s.requirePermission(rbac.PermissionApprovalsApprove, s.requireHumanPrincipal(s.rejectChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/cancel", s.requirePermission(rbac.PermissionRequestsWrite, s.requireHumanPrincipal(s.cancelChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/schedule", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.scheduleChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/unschedule", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.unscheduleChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/execute", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.executeChangeRequest)))
	s.mux.HandleFunc("POST /api/v1/change-requests/{id}/rollback", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.rollbackChangeRequest)))
	s.mux.HandleFunc("GET /api/v1/change-requests/{id}/diff", s.requirePermission(rbac.PermissionRequestsRead, s.getChangeRequestDiff))
	s.mux.HandleFunc("GET /api/v1/change-requests/{id}/rollback-plan", s.requirePermission(rbac.PermissionRequestsRead, s.getChangeRequestRollbackPlan))
	s.mux.HandleFunc("GET /api/v1/dns/provider/health", s.requirePermission(rbac.PermissionDNSExport, s.dnsProviderHealth))
	s.mux.HandleFunc("GET /api/v1/dns/provider/zones", s.requirePermission(rbac.PermissionDNSExport, s.dnsProviderZones))
	s.mux.HandleFunc("POST /api/v1/dns/query", s.requirePermission(rbac.PermissionDNSExport, s.queryDNS))
	s.mux.HandleFunc("POST /api/v1/dns/plan", s.requirePermission(rbac.PermissionDNSPlan, s.planDNSAction))
	s.mux.HandleFunc("POST /api/v1/dns/apply", s.requirePermission(rbac.PermissionDNSApply, s.requireHumanPrincipal(s.applyDNSAction)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/engine/export", s.requirePermission(rbac.PermissionDNSExport, s.exportEngineZone))
	s.mux.HandleFunc("POST /api/v1/backups", s.requirePermission(rbac.PermissionBackupsWrite, s.requireHumanPrincipal(s.createBackup)))
	s.mux.HandleFunc("GET /api/v1/backups", s.requirePermission(rbac.PermissionBackupsRead, s.listBackups))
	s.mux.HandleFunc("GET /api/v1/backups/{id}", s.requirePermission(rbac.PermissionBackupsRead, s.getBackup))
	s.mux.HandleFunc("POST /api/v1/backups/{id}/verify", s.requirePermission(rbac.PermissionBackupsWrite, s.requireHumanPrincipal(s.verifyBackup)))
	s.mux.HandleFunc("GET /api/v1/backups/{id}/manifest", s.requirePermission(rbac.PermissionBackupsRead, s.getBackupManifest))
	s.mux.HandleFunc("GET /api/v1/backups/{id}/download", s.requirePermission(rbac.PermissionBackupsRead, s.getBackupDownload))
	s.mux.HandleFunc("POST /api/v1/restores/plan", s.requirePermission(rbac.PermissionBackupsRead, s.planRestore))
	s.mux.HandleFunc("POST /api/v1/restores", s.requirePermission(rbac.PermissionBackupsWrite, s.requireHumanPrincipal(s.createRestore)))
	s.mux.HandleFunc("GET /api/v1/restores", s.requirePermission(rbac.PermissionBackupsRead, s.listRestores))
	s.mux.HandleFunc("GET /api/v1/restores/{id}", s.requirePermission(rbac.PermissionBackupsRead, s.getRestore))
	s.mux.HandleFunc("POST /api/v1/restores/{id}/cancel", s.requirePermission(rbac.PermissionBackupsWrite, s.requireHumanPrincipal(s.cancelRestore)))
	s.mux.HandleFunc("POST /api/v1/support-bundles", s.requirePermission(rbac.PermissionSupportWrite, s.requireHumanPrincipal(s.createSupportBundle)))
	s.mux.HandleFunc("GET /api/v1/support-bundles", s.requirePermission(rbac.PermissionSupportRead, s.listSupportBundles))
	s.mux.HandleFunc("GET /api/v1/support-bundles/{id}", s.requirePermission(rbac.PermissionSupportRead, s.getSupportBundle))
	s.mux.HandleFunc("GET /api/v1/support-bundles/{id}/manifest", s.requirePermission(rbac.PermissionSupportRead, s.getSupportBundleManifest))
	s.mux.HandleFunc("GET /api/v1/support-bundles/{id}/download", s.requirePermission(rbac.PermissionSupportRead, s.getSupportBundleDownload))
	s.mux.HandleFunc("GET /api/v1/ops/status", s.requirePermission(rbac.PermissionOpsRead, s.opsStatus))
	s.mux.HandleFunc("GET /api/v1/ops/diagnostics", s.requirePermission(rbac.PermissionDiagnosticsRead, s.opsDiagnostics))
	s.mux.HandleFunc("GET /api/v1/ops/metrics-summary", s.requirePermission(rbac.PermissionOpsRead, s.opsMetricsSummary))
	s.mux.HandleFunc("GET /api/v1/ops/dns/query-volume", s.requirePermission(rbac.PermissionOpsRead, s.opsDNSQueryVolume))
	s.mux.HandleFunc("GET /api/v1/ops/dns/response-codes", s.requirePermission(rbac.PermissionOpsRead, s.opsDNSResponseCodes))
	s.mux.HandleFunc("GET /api/v1/ops/dns/cache", s.requirePermission(rbac.PermissionOpsRead, s.opsDNSCache))
	s.mux.HandleFunc("GET /api/v1/ops/dns/data-quality", s.requirePermission(rbac.PermissionOpsRead, s.opsDNSDataQuality))
	s.mux.HandleFunc("GET /api/v1/ops/alerts/active", s.requirePermission(rbac.PermissionOpsRead, s.opsActiveAlerts))
	s.mux.HandleFunc("POST /api/v1/ops/acceptance/run", s.requirePermission(rbac.PermissionOpsWrite, s.requireHumanPrincipal(s.runAcceptance)))
	s.mux.HandleFunc("GET /api/v1/ops/acceptance/runs", s.requirePermission(rbac.PermissionOpsRead, s.listAcceptanceRuns))
	s.mux.HandleFunc("GET /api/v1/ops/acceptance/runs/{id}", s.requirePermission(rbac.PermissionOpsRead, s.getAcceptanceRun))
	s.mux.HandleFunc("POST /api/v1/deployments/profiles", s.requirePermission(rbac.PermissionDeploymentsWrite, s.requireHumanPrincipal(s.createDeploymentProfile)))
	s.mux.HandleFunc("GET /api/v1/deployments/profiles", s.requirePermission(rbac.PermissionDeploymentsRead, s.listDeploymentProfiles))
	s.mux.HandleFunc("GET /api/v1/deployments/profiles/{id}", s.requirePermission(rbac.PermissionDeploymentsRead, s.getDeploymentProfile))
	s.mux.HandleFunc("POST /api/v1/deployments/validate", s.requirePermission(rbac.PermissionDeploymentsRead, s.validateDeployment))
	s.mux.HandleFunc("POST /api/v1/deployments/plan", s.requirePermission(rbac.PermissionDeploymentsPlan, s.requireHumanPrincipal(s.planDeployment)))
	s.mux.HandleFunc("GET /api/v1/deployments/plans", s.requirePermission(rbac.PermissionDeploymentsRead, s.listDeploymentPlans))
	s.mux.HandleFunc("GET /api/v1/deployments/plans/{id}", s.requirePermission(rbac.PermissionDeploymentsRead, s.getDeploymentPlan))
	s.mux.HandleFunc("POST /api/v1/deployments/plans/{id}/simulate", s.requirePermission(rbac.PermissionDeploymentsSimulate, s.requireHumanPrincipal(s.simulateDeploymentPlan)))
	s.mux.HandleFunc("POST /api/v1/deployments/plans/{id}/acceptance", s.requirePermission(rbac.PermissionDeploymentsAcceptance, s.requireHumanPrincipal(s.runDeploymentAcceptance)))
	s.mux.HandleFunc("POST /api/v1/deployments/plans/{id}/cancel", s.requirePermission(rbac.PermissionDeploymentsCancel, s.requireHumanPrincipal(s.cancelDeploymentPlan)))
	s.mux.HandleFunc("GET /api/v1/deployments/plans/{id}/rollback-plan", s.requirePermission(rbac.PermissionDeploymentsRead, s.getDeploymentRollbackPlan))
	s.mux.HandleFunc("POST /api/v1/topology/sites", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.createTopologySite)))
	s.mux.HandleFunc("GET /api/v1/topology/sites", s.requirePermission(rbac.PermissionTopologyRead, s.listTopologySites))
	s.mux.HandleFunc("GET /api/v1/topology/sites/{id}", s.requirePermission(rbac.PermissionTopologyRead, s.getTopologySite))
	s.mux.HandleFunc("PATCH /api/v1/topology/sites/{id}", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.updateTopologySite)))
	s.mux.HandleFunc("DELETE /api/v1/topology/sites/{id}", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.disableTopologySite)))
	s.mux.HandleFunc("GET /api/v1/topology", s.requirePermission(rbac.PermissionTopologyRead, s.getTopology))
	s.mux.HandleFunc("POST /api/v1/topology/validate", s.requirePermission(rbac.PermissionTopologyRead, s.validateTopology))
	s.mux.HandleFunc("POST /api/v1/topology/plan", s.requirePermission(rbac.PermissionTopologyRead, s.planTopology))
	s.mux.HandleFunc("POST /api/v1/topology/apply", s.requirePermission(rbac.PermissionTopologyApply, s.requireHumanPrincipal(s.applyTopology)))
	s.mux.HandleFunc("GET /api/v1/topology/versions", s.requirePermission(rbac.PermissionTopologyRead, s.listTopologyVersions))
	s.mux.HandleFunc("GET /api/v1/topology/health", s.requirePermission(rbac.PermissionTopologyRead, s.getTopologyHealth))
	s.mux.HandleFunc("POST /api/v1/topology/authoritative-clusters", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.createAuthoritativeCluster)))
	s.mux.HandleFunc("GET /api/v1/topology/authoritative-clusters", s.requirePermission(rbac.PermissionTopologyRead, s.listAuthoritativeClusters))
	s.mux.HandleFunc("GET /api/v1/topology/authoritative-clusters/{id}", s.requirePermission(rbac.PermissionTopologyRead, s.getAuthoritativeCluster))
	s.mux.HandleFunc("POST /api/v1/topology/resolver-pools", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.createResolverPool)))
	s.mux.HandleFunc("GET /api/v1/topology/resolver-pools", s.requirePermission(rbac.PermissionTopologyRead, s.listResolverPools))
	s.mux.HandleFunc("POST /api/v1/topology/edge-pools", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.createEdgePool)))
	s.mux.HandleFunc("GET /api/v1/topology/edge-pools", s.requirePermission(rbac.PermissionTopologyRead, s.listEdgePools))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/replication-policy", s.requirePermission(rbac.PermissionTopologyWrite, s.requireHumanPrincipal(s.setZoneReplicationPolicy)))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/replication-policy", s.requirePermission(rbac.PermissionTopologyRead, s.getZoneReplicationPolicy))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/replication-status", s.requirePermission(rbac.PermissionTopologyRead, s.getZoneReplicationStatus))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/replication-status/check", s.requirePermission(rbac.PermissionTopologyObserve, s.checkZoneReplicationStatus))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/replication-history", s.requirePermission(rbac.PermissionTopologyRead, s.listZoneReplicationHistory))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/observed-state", s.requirePermission(rbac.PermissionTopologyRead, s.getZoneObservedState))
	s.mux.HandleFunc("POST /api/v1/zones/{id}/observed-state", s.requirePermission(rbac.PermissionTopologyObserve, s.recordZoneObservedState))
	s.mux.HandleFunc("GET /api/v1/zones/{id}/observed-state/history", s.requirePermission(rbac.PermissionTopologyRead, s.listZoneObservedStateHistory))
	s.mux.HandleFunc("GET /api/v1/topology/observed-state", s.requirePermission(rbac.PermissionTopologyRead, s.listTopologyObservedStates))
	s.mux.HandleFunc("GET /api/v1/topology/replication-status", s.requirePermission(rbac.PermissionTopologyRead, s.listTopologyReplicationStatus))
	s.mux.HandleFunc("GET /api/v1/topology/replication/history", s.requirePermission(rbac.PermissionTopologyRead, s.listTopologyReplicationHistory))
	s.mux.HandleFunc("GET /api/v1/topology/replication/slo", s.requirePermission(rbac.PermissionTopologyRead, s.getTopologyReplicationSLO))
	s.mux.HandleFunc("POST /api/v1/topology/replication/check", s.requirePermission(rbac.PermissionTopologyObserve, s.checkTopologyReplication))
	s.mux.HandleFunc("POST /api/v1/topology/tsig-keys", s.requirePermission(rbac.PermissionTopologyTSIGWrite, s.requireHumanPrincipal(s.createTSIGKey)))
	s.mux.HandleFunc("GET /api/v1/topology/tsig-keys", s.requirePermission(rbac.PermissionTopologyTSIGRead, s.listTSIGKeys))
	s.mux.HandleFunc("GET /api/v1/topology/tsig-keys/custody-status", s.requirePermission(rbac.PermissionTopologyTSIGRead, s.getTSIGCustodyStatus))
	s.mux.HandleFunc("POST /api/v1/topology/tsig-keys/{id}/rotation-plan", s.requirePermission(rbac.PermissionTopologyTSIGRead, s.planTSIGRotation))
	s.mux.HandleFunc("GET /api/v1/topology/tsig-keys/rotation-due", s.requirePermission(rbac.PermissionTopologyTSIGRead, s.listTSIGRotationDue))
	s.mux.HandleFunc("POST /api/v1/topology/tsig-keys/{id}/rotate", s.requirePermission(rbac.PermissionTopologyTSIGWrite, s.requireHumanPrincipal(s.rotateTSIGKey)))
	s.mux.HandleFunc("POST /api/v1/topology/tsig-keys/{id}/deprecate", s.requirePermission(rbac.PermissionTopologyTSIGWrite, s.requireHumanPrincipal(s.deprecateTSIGKey)))
	s.mux.HandleFunc("POST /api/v1/topology/tsig-keys/{id}/revoke", s.requirePermission(rbac.PermissionTopologyTSIGWrite, s.requireHumanPrincipal(s.revokeTSIGKey)))
	s.mux.HandleFunc("DELETE /api/v1/topology/tsig-keys/{id}", s.requirePermission(rbac.PermissionTopologyTSIGWrite, s.requireHumanPrincipal(s.revokeTSIGKey)))
	s.mux.HandleFunc("POST /api/v1/topology/failover/plan", s.requirePermission(rbac.PermissionTopologyRead, s.planFailover))
	s.mux.HandleFunc("POST /api/v1/topology/failover/simulate", s.requirePermission(rbac.PermissionTopologyRead, s.simulateFailover))
	s.mux.HandleFunc("POST /api/v1/topology/failover/record-event", s.requirePermission(rbac.PermissionTopologyFailover, s.requireHumanPrincipal(s.recordFailoverEvent)))
	s.mux.HandleFunc("GET /api/v1/topology/failover/events", s.requirePermission(rbac.PermissionTopologyRead, s.listFailoverEvents))
}

func (s *Server) baseMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Request-ID", requestID(r))
		w.Header().Set("X-Request-ID", requestID(r))
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("panic recovered", "request_id", requestID(r), "error", recovered)
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
			}
		}()
		if s.idempotencyReplayMiddleware(w, r, next) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, authentication, ok := s.authenticateRequest(w, r)
		if !ok {
			return
		}
		ctx := auth.WithActor(r.Context(), actor)
		ctx = auth.WithAuthentication(ctx, authentication)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requirePermission(permission rbac.Permission, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.ActorFromContext(r.Context())
		if !rbac.HasAnyRolePermission(actor.Roles, actor.Scopes, permission) {
			if s.metrics != nil {
				s.metrics.IncRBACDenied(string(permission))
			}
			s.auditDenied(r, actor, "authz.denied", "permission", string(permission), "FORBIDDEN", "actor is not authorized")
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "actor is not authorized")
			return
		}
		if actor.Type == auth.ActorTypeAPIToken {
			next(w, r)
			return
		}
		s.requireHumanActionAuthentication(next)(w, r)
	})
}

func (s *Server) requireHumanPrincipal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := auth.ActorFromContext(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "authentication is required")
			return
		}
		if actor.Type != auth.ActorTypeUser {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			s.auditDenied(r, actor, "authz.human_principal_required", "request", r.URL.Path, "HUMAN_PRINCIPAL_REQUIRED", "human user principal is required")
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "actor is not authorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireHumanActionAuthentication(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := auth.ActorFromContext(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "authentication is required")
			return
		}
		if actor.Type != auth.ActorTypeUser {
			s.auditDenied(r, actor, "authz.denied", "request", r.URL.Path, "FORBIDDEN", "a human session is required")
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "a human session is required")
			return
		}
		if !s.actionAuthenticationFresh(r, actor) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			s.auditDenied(r, actor, "authn.action_reauthentication_required", "request", r.URL.Path, "ACTION_REAUTHENTICATION_REQUIRED", "fresh human authentication is required")
			writeError(w, r, http.StatusPreconditionRequired, "ACTION_REAUTHENTICATION_REQUIRED", "fresh human authentication is required")
			return
		}
		if !s.actionMFAFresh(r, actor) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			s.auditDenied(r, actor, "authn.mfa_required", "request", r.URL.Path, "MFA_REQUIRED", "fresh MFA verification is required")
			writeError(w, r, http.StatusPreconditionRequired, "MFA_REQUIRED", "fresh MFA verification is required")
			return
		}
		next(w, r)
	}
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request) (auth.Actor, auth.Authentication, bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "authn.missing", "request", r.URL.Path, "UNAUTHENTICATED", "missing bearer token")
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "missing bearer token")
		return auth.Actor{}, auth.Authentication{}, false
	}
	if len(values) != 1 {
		s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "authn.invalid", "request", r.URL.Path, "UNAUTHENTICATED", "invalid bearer token")
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid bearer token")
		return auth.Actor{}, auth.Authentication{}, false
	}
	header := values[0]
	if header == "" || !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "authn.missing", "request", r.URL.Path, "UNAUTHENTICATED", "missing bearer token")
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "missing bearer token")
		return auth.Actor{}, auth.Authentication{}, false
	}
	rawToken := header[len("Bearer "):]
	if !validDirectBearerToken(rawToken) {
		s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "authn.invalid", "request", r.URL.Path, "UNAUTHENTICATED", "invalid bearer token")
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid bearer token")
		return auth.Actor{}, auth.Authentication{}, false
	}
	tokenHash := auth.HashBearerToken(rawToken)

	session, err := s.store.GetSessionByTokenHash(r.Context(), tokenHash)
	if err == nil {
		return actorFromUser(session.User, nil), localSessionAuthentication(session), true
	}
	apiToken, tokenErr := s.store.GetAPITokenByHash(r.Context(), tokenHash)
	if tokenErr == nil {
		actor := actorFromUser(apiToken.User, apiToken.Scopes)
		actor.PrincipalID = apiToken.OwnerUserID
		actor.ID = apiToken.ID
		actor.Type = auth.ActorTypeAPIToken
		actor.DisplayName = apiToken.DisplayName
		return actor, auth.Authentication{Method: auth.AuthenticationMethodAPIToken}, true
	}
	if s.oidcAuthenticator != nil && strings.Count(rawToken, ".") == 2 {
		principal, oidcErr := s.oidcAuthenticator.Authenticate(r.Context(), rawToken)
		if oidcErr == nil {
			user, userErr := s.store.GetUserByOIDCIdentity(r.Context(), principal.Issuer, principal.Subject)
			if userErr == nil && user.Status == "active" {
				_ = s.store.UpdateUserLogin(r.Context(), user.ID, true)
				actor := actorFromUser(user, nil)
				actor = actorWithOIDCGroupMappings(actor, s.oidcMappedRoles(principal))
				return actor, auth.Authentication{
					Method:          auth.AuthenticationMethodOIDC,
					AuthenticatedAt: principal.AuthenticatedAt,
				}, true
			}
		}
	}

	s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "authn.invalid", "request", r.URL.Path, "UNAUTHENTICATED", "invalid bearer token")
	writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "invalid bearer token")
	return auth.Actor{}, auth.Authentication{}, false
}

func validDirectBearerToken(value string) bool {
	if value == "" || len(value) > 4096 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	return true
}

func localSessionAuthentication(session store.AuthSession) auth.Authentication {
	authentication := auth.Authentication{Method: auth.AuthenticationMethodLocalSession}
	createdAt, err := time.Parse(time.RFC3339Nano, session.CreatedAt)
	if err == nil {
		authentication.AuthenticatedAt = createdAt.UTC()
	}
	mfaVerifiedAt, err := time.Parse(time.RFC3339Nano, session.MFAVerifiedAt)
	if err == nil {
		authentication.MFAAuthenticatedAt = mfaVerifiedAt.UTC()
	}
	return authentication
}

func (s *Server) actionAuthenticationFresh(r *http.Request, actor auth.Actor) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if actor.Type != auth.ActorTypeUser {
		return false
	}
	authentication, ok := auth.AuthenticationFromContext(r.Context())
	if !ok || authentication.AuthenticatedAt.IsZero() {
		return false
	}
	now := time.Now().UTC()
	switch authentication.Method {
	case auth.AuthenticationMethodLocalSession:
		if authentication.AuthenticatedAt.After(now) {
			return false
		}
	case auth.AuthenticationMethodOIDC:
		if authentication.AuthenticatedAt.After(now.Add(time.Minute)) {
			return false
		}
	default:
		return false
	}
	return !authentication.AuthenticatedAt.Before(now.Add(-s.actionAuthenticationMaxAge))
}

func (s *Server) actionMFAFresh(r *http.Request, actor auth.Actor) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if !s.mfaEnabled || !s.mfaRequiredForAdmins || !actorHasAdminRole(actor) {
		return true
	}
	if r.URL.Path == "/api/v1/security/mfa/totp/enroll" || r.URL.Path == "/api/v1/security/mfa/totp/verify" {
		return true
	}
	credentials, err := s.store.ListUserMFACredentials(r.Context(), userIDForActor(actor))
	if err != nil {
		return false
	}
	hasActive := false
	for _, credential := range credentials {
		if credential.Method == "totp" && credential.Status == "active" {
			hasActive = true
			break
		}
	}
	if !hasActive {
		return true
	}
	authentication, ok := auth.AuthenticationFromContext(r.Context())
	if !ok || authentication.MFAAuthenticatedAt.IsZero() {
		return false
	}
	now := time.Now().UTC()
	if authentication.MFAAuthenticatedAt.After(now) {
		return false
	}
	return !authentication.MFAAuthenticatedAt.Before(now.Add(-s.actionAuthenticationMaxAge))
}

func actorHasAdminRole(actor auth.Actor) bool {
	for _, role := range actor.Roles {
		switch role {
		case rbac.RolePlatformAdmin, rbac.RoleDNSAdmin:
			return true
		}
	}
	return false
}

func (s *Server) oidcMappedRoles(principal identity.Principal) []string {
	if len(principal.Groups) == 0 {
		return nil
	}
	groups := make(map[string]struct{}, len(principal.Groups))
	for _, group := range principal.Groups {
		groups[group] = struct{}{}
	}
	roles := []string{}
	seenRoles := map[string]struct{}{}
	for _, provider := range s.identityProviders {
		if provider.Type != "oidc" || !provider.Enabled || len(provider.GroupMappings) == 0 {
			continue
		}
		issuer := strings.TrimSpace(provider.IssuerURL)
		if issuer == "" {
			issuer = s.oidcAuthenticator.ConfiguredIssuer()
		}
		if issuer != principal.Issuer {
			continue
		}
		if validation := security.ValidateGroupMappings(provider.GroupMappings); !validation.Valid {
			continue
		}
		for _, mapping := range provider.GroupMappings {
			if _, ok := groups[strings.TrimSpace(mapping.ExternalGroup)]; !ok {
				continue
			}
			role := strings.TrimSpace(mapping.Role)
			if _, duplicate := seenRoles[role]; duplicate {
				continue
			}
			seenRoles[role] = struct{}{}
			roles = append(roles, role)
		}
	}
	sort.Strings(roles)
	return roles
}

func actorWithOIDCGroupMappings(actor auth.Actor, mappedRoles []string) auth.Actor {
	if len(mappedRoles) == 0 {
		return actor
	}
	seen := map[string]struct{}{}
	roles := make([]string, 0, len(actor.Roles)+len(mappedRoles))
	for _, role := range actor.Roles {
		if _, duplicate := seen[role]; duplicate {
			continue
		}
		seen[role] = struct{}{}
		roles = append(roles, role)
	}
	for _, role := range mappedRoles {
		if _, duplicate := seen[role]; duplicate {
			continue
		}
		seen[role] = struct{}{}
		roles = append(roles, role)
	}
	sort.Strings(roles)
	actor.Roles = roles
	actor.Permissions = rbac.EffectivePermissions(actor.Roles, actor.Scopes)
	return actor
}

type OIDCAuthenticator interface {
	Authenticate(context.Context, string) (identity.Principal, error)
	ConfiguredIssuer() string
}

type LDAPAuthenticator interface {
	Authenticate(context.Context, string, string) (identity.Principal, error)
	ConfiguredURL() string
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.agentLeaseClock.Status() != agentLeaseClockSafe {
		w.Header().Set("Cache-Control", "no-store")
		writeError(w, r, http.StatusServiceUnavailable, "AGENT_LEASE_TIME_UNSAFE", "manager lease time source is unsafe")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.store.Ready(ctx); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "STORE_NOT_READY", "manager store is not ready")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]string{
		"status": "ready",
	})
}

func (s *Server) versionInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, models.VersionInfo{
		Product:    "HexDNS Airgap",
		Service:    "manager-api",
		APIVersion: "v1",
		Version:    s.version,
	})
}

func (s *Server) listZones(w http.ResponseWriter, r *http.Request) {
	if rejectDNSInventoryReadQuery(w, r, "zone inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zones, err := s.store.ListZones(r.Context())
	if err != nil {
		s.logger.Error("list zones failed", "error", err)
		writeError(w, r, http.StatusInternalServerError, "ZONE_LIST_FAILED", "could not list zones")
		return
	}

	writeJSON(w, r, http.StatusOK, zones)
}

func (s *Server) createZone(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "zone create") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var payload models.ZoneCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxZoneCreateBodyBytes) {
		return
	}

	input, ok := validateZoneCreate(w, r, payload)
	if !ok {
		return
	}

	zone, err := s.store.CreateZone(r.Context(), input, s.auditEvent(r, idempotencyKey, "zone.create", "zone", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_CREATE_FAILED", "could not create zone")
		return
	}

	writeJSON(w, r, http.StatusCreated, zone)
}

func (s *Server) getZone(w http.ResponseWriter, r *http.Request) {
	if rejectDNSInventoryReadQuery(w, r, "zone detail read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}

	writeJSON(w, r, http.StatusOK, zone)
}

func (s *Server) updateZone(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "zone update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var payload models.ZonePatchRequest
	if !decodeRequiredJSON(w, r, &payload, maxZonePatchBodyBytes) {
		return
	}

	input, ok := validateZoneUpdate(w, r, payload)
	if !ok {
		return
	}

	zone, err := s.store.UpdateZone(r.Context(), r.PathValue("id"), input, s.auditEvent(r, idempotencyKey, "zone.update", "zone", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_UPDATE_FAILED", "could not update zone")
		return
	}

	writeJSON(w, r, http.StatusOK, zone)
}

func (s *Server) deleteZone(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "zone delete") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	zone, err := s.store.SoftDeleteZone(r.Context(), r.PathValue("id"), s.auditEvent(r, idempotencyKey, "zone.soft_delete", "zone", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_DELETE_FAILED", "could not mark zone pending delete")
		return
	}

	writeJSON(w, r, http.StatusOK, zone)
}

func (s *Server) listZoneRecords(w http.ResponseWriter, r *http.Request) {
	if rejectDNSInventoryReadQuery(w, r, "zone record inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	records, err := s.store.ListRecords(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "RECORD_LIST_FAILED", "could not list records")
		return
	}

	writeJSON(w, r, http.StatusOK, records)
}

func rejectDNSInventoryReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters; use the dedicated search endpoint for filtered record lookup", field)
	return true
}

func (s *Server) createRecord(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "record create") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}

	var payload models.RecordCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxRecordCreateBodyBytes) {
		return
	}

	input, ok := validateRecordCreate(w, r, zone, payload)
	if !ok {
		return
	}

	record, err := s.store.CreateRecord(r.Context(), zone.ID, input, s.auditEvent(r, idempotencyKey, "record.create", "record", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "RECORD_CREATE_FAILED", "could not create record")
		return
	}

	writeJSON(w, r, http.StatusCreated, record)
}

func (s *Server) updateRecord(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "record update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var payload models.RecordPatchRequest
	if !decodeRequiredJSON(w, r, &payload, maxRecordPatchBodyBytes) {
		return
	}

	existing, err := s.store.GetRecord(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "RECORD_GET_FAILED", "could not get record")
		return
	}
	zone, err := s.store.GetZone(r.Context(), existing.ZoneID)
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}

	input, ok := validateRecordUpdate(w, r, zone, existing, payload)
	if !ok {
		return
	}

	record, err := s.store.UpdateRecord(r.Context(), r.PathValue("id"), input, s.auditEvent(r, idempotencyKey, "record.update", "record", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "RECORD_UPDATE_FAILED", "could not update record")
		return
	}

	writeJSON(w, r, http.StatusOK, record)
}

func (s *Server) deleteRecord(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "record delete") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	record, err := s.store.SoftDeleteRecord(r.Context(), r.PathValue("id"), s.auditEvent(r, idempotencyKey, "record.soft_delete", "record", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "RECORD_DELETE_FAILED", "could not disable record")
		return
	}

	writeJSON(w, r, http.StatusOK, record)
}

func rejectDNSMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters; supply mutation fields in the JSON body when required", field)
	return true
}

func (s *Server) searchRecords(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	query, ok := strictQueryValues(w, r, "query")
	if !ok {
		return
	}
	searchQuery, ok := strictOptionalStringQuery(query, w, r, "q")
	if !ok {
		return
	}
	recordType, ok := strictOptionalStringQuery(query, w, r, "type")
	if !ok {
		return
	}
	zoneID, ok := strictOptionalStringQuery(query, w, r, "zoneId")
	if !ok {
		return
	}
	filter := store.RecordSearchFilter{
		Query:  searchQuery,
		Type:   models.RecordType(strings.ToUpper(recordType)),
		ZoneID: zoneID,
	}

	records, err := s.store.SearchRecords(r.Context(), filter)
	if err != nil {
		s.logger.Error("search records failed", "error", err)
		writeError(w, r, http.StatusInternalServerError, "RECORD_SEARCH_FAILED", "could not search records")
		return
	}

	writeJSON(w, r, http.StatusOK, records)
}

func (s *Server) createChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow create") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload changeRequestCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxChangeRequestCreateBodyBytes) {
		return
	}
	title := strings.TrimSpace(payload.Title)
	if title == "" {
		writeFieldError(w, r, http.StatusBadRequest, "TITLE_REQUIRED", "title is required", "title")
		return
	}
	if len(payload.Items) == 0 {
		writeFieldError(w, r, http.StatusBadRequest, "ITEMS_REQUIRED", "at least one change item is required", "items")
		return
	}
	if len(payload.Items) > s.maxChangeItems {
		writeFieldError(w, r, http.StatusBadRequest, "MAX_CHANGE_ITEMS_EXCEEDED", fmt.Sprintf("change request cannot contain more than %d items", s.maxChangeItems), "items")
		return
	}
	if !validateChangeRequestItems(w, r, payload.Items) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.CreateChangeRequest(r.Context(), store.ChangeRequestCreate{
		Title:                title,
		Description:          payload.Description,
		Reason:               payload.Reason,
		TicketRef:            payload.TicketRef,
		ZoneID:               strings.TrimSpace(payload.ZoneID),
		ZoneName:             strings.TrimSpace(payload.ZoneName),
		RequesterActorID:     actor.ID,
		RequesterPrincipalID: workflow.PrincipalID(actor),
		RequesterDisplayName: actor.DisplayName,
		Items:                payload.Items,
	}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.created", "", "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_CREATE_FAILED", "could not create change request")
		return
	}
	writeJSON(w, r, http.StatusCreated, cr)
}

func (s *Server) listChangeRequests(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	query, ok := strictQueryValues(w, r, "query")
	if !ok {
		return
	}
	status, ok := strictOptionalStringQuery(query, w, r, "status")
	if !ok {
		return
	}
	risk, ok := strictOptionalStringQuery(query, w, r, "risk")
	if !ok {
		return
	}
	requester, ok := strictOptionalStringQuery(query, w, r, "requester")
	if !ok {
		return
	}
	zoneID, ok := strictOptionalStringQuery(query, w, r, "zone_id")
	if !ok {
		return
	}
	zoneIDAlias, ok := strictOptionalStringQuery(query, w, r, "zoneId")
	if !ok {
		return
	}
	if zoneID != "" && zoneIDAlias != "" {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "zone_id and zoneId cannot both be supplied", "zone_id")
		return
	}
	if zoneID == "" {
		zoneID = zoneIDAlias
	}
	from, ok := strictOptionalStringQuery(query, w, r, "from")
	if !ok {
		return
	}
	to, ok := strictOptionalStringQuery(query, w, r, "to")
	if !ok {
		return
	}
	filter := store.ChangeRequestFilter{
		Status:    models.ChangeRequestStatus(strings.TrimSpace(status)),
		Risk:      models.Risk(strings.TrimSpace(risk)),
		Requester: strings.TrimSpace(requester),
		ZoneID:    strings.TrimSpace(zoneID),
		From:      strings.TrimSpace(from),
		To:        strings.TrimSpace(to),
	}
	requests, err := s.store.ListChangeRequests(r.Context(), filter)
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_LIST_FAILED", "could not list change requests")
		return
	}
	writeJSON(w, r, http.StatusOK, requests)
}

func (s *Server) getChangeRequest(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	writeJSON(w, r, http.StatusOK, cr)
}

func (s *Server) updateChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload changeRequestPatchRequest
	if !decodeRequiredJSON(w, r, &payload, maxChangeRequestPatchBodyBytes) {
		return
	}
	if payload.Items != nil && !validateChangeRequestItems(w, r, *payload.Items) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.UpdateChangeRequest(r.Context(), r.PathValue("id"), store.ChangeRequestUpdate{
		Title:       payload.Title,
		Description: payload.Description,
		Reason:      payload.Reason,
		TicketRef:   payload.TicketRef,
		ZoneID:      payload.ZoneID,
		ZoneName:    payload.ZoneName,
		Items:       payload.Items,
	}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.updated", r.PathValue("id"), "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_UPDATE_FAILED", "could not update change request")
		return
	}
	writeJSON(w, r, http.StatusOK, cr)
}

func (s *Server) submitChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow submit") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	plan, ok := s.planChangeRequest(w, r, cr)
	if !ok {
		return
	}
	if err := multiRRSetAtomicityError(plan.Items); err != nil {
		actor, _ := auth.ActorFromContext(r.Context())
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.submitted", cr.ID, "failure", "DNS_MULTIRRSET_ATOMICITY_UNPROVEN", err.Error()))
		writeError(w, r, http.StatusConflict, "DNS_MULTIRRSET_ATOMICITY_UNPROVEN", "consistency-required multi-RRset changes are disabled until serving atomicity is proven")
		return
	}
	if !plan.ValidationResult.Valid {
		actor, _ := auth.ActorFromContext(r.Context())
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.submitted", cr.ID, "failure", "CHANGE_REQUEST_VALIDATION_FAILED", "change request validation failed"))
		writeJSON(w, r, http.StatusBadRequest, map[string]any{
			"validationResult": plan.ValidationResult,
			"riskAssessment":   plan.RiskAssessment,
			"diff":             plan.Diff,
			"rollbackPlan":     plan.RollbackPlan,
		})
		return
	}
	status := workflow.SubmissionStatus(plan.RiskAssessment, workflow.Policy{AutoApproveLowRisk: s.autoApproveLowRisk})
	approvalSummary := plan.ApprovalSummary
	if status == models.ChangeRequestStatusApproved {
		approvalSummary.RequiredApprovals = 0
		approvalSummary.ReceivedApprovals = 0
		approvalSummary.QuorumSatisfied = true
		approvalSummary.DistinctApprovers = nil
	}
	actor, _ := auth.ActorFromContext(r.Context())
	updated, err := s.store.SubmitChangeRequest(r.Context(), cr.ID, store.ChangeRequestSubmit{
		Status:           status,
		Risk:             plan.RiskAssessment.Level,
		Diff:             plan.Diff,
		RiskAssessment:   plan.RiskAssessment,
		RollbackPlan:     plan.RollbackPlan,
		ValidationResult: plan.ValidationResult,
		Items:            plan.Items,
		ApprovalSummary:  approvalSummary,
	}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.submitted", cr.ID, "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_SUBMIT_FAILED", "could not submit change request")
		return
	}
	if status == models.ChangeRequestStatusApproved {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.quorum_satisfied", cr.ID, "success", "", "low-risk request auto-approved by configuration"))
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) approveChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow approve") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload changeRequestDecisionRequest
	if !decodeOptionalJSON(w, r, &payload) {
		return
	}
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	requesterPrincipal := cr.RequesterPrincipalID
	if requesterPrincipal == "" {
		requesterPrincipal = cr.RequesterActorID
	}
	if err := workflow.CanApprove(requesterPrincipal, actor); err != nil {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.approved", cr.ID, "denied", "APPROVAL_DENIED", err.Error()))
		writeError(w, r, http.StatusForbidden, "APPROVAL_DENIED", err.Error())
		return
	}
	wasSatisfied := cr.ApprovalSummary != nil && cr.ApprovalSummary.QuorumSatisfied
	updated, err := s.store.AddApproval(r.Context(), cr.ID, store.ApprovalCreate{
		ActorID:           actor.ID,
		ActorType:         actor.Type,
		PrincipalID:       workflow.PrincipalID(actor),
		DisplayName:       actor.DisplayName,
		Decision:          "approved",
		Note:              string(payload.Note),
		RequiredApprovals: workflow.RequiredApprovalsForRisk(cr.Risk, s.approvalPolicy),
	}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.approved", cr.ID, "success", "", ""))
	if err != nil {
		s.writeWorkflowDecisionStoreError(w, r, err, "CHANGE_REQUEST_APPROVE_FAILED", "could not approve change request")
		return
	}
	if !wasSatisfied && updated.ApprovalSummary != nil && updated.ApprovalSummary.QuorumSatisfied {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.quorum_satisfied", cr.ID, "success", "", "approval quorum satisfied"))
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) rejectChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow reject") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload changeRequestDecisionRequest
	if !decodeOptionalJSON(w, r, &payload) {
		return
	}
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	requesterPrincipal := cr.RequesterPrincipalID
	if requesterPrincipal == "" {
		requesterPrincipal = cr.RequesterActorID
	}
	if err := workflow.CanReject(requesterPrincipal, actor); err != nil {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rejected", cr.ID, "denied", "REJECTION_DENIED", err.Error()))
		writeError(w, r, http.StatusForbidden, "REJECTION_DENIED", err.Error())
		return
	}
	updated, err := s.store.RejectChangeRequest(r.Context(), cr.ID, store.ApprovalCreate{
		ActorID:           actor.ID,
		ActorType:         actor.Type,
		PrincipalID:       workflow.PrincipalID(actor),
		DisplayName:       actor.DisplayName,
		Decision:          "rejected",
		Note:              string(payload.Note),
		RequiredApprovals: workflow.RequiredApprovalsForRisk(cr.Risk, s.approvalPolicy),
	}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rejected", cr.ID, "success", "", ""))
	if err != nil {
		s.writeWorkflowDecisionStoreError(w, r, err, "CHANGE_REQUEST_REJECT_FAILED", "could not reject change request")
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) cancelChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow cancel") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.CancelChangeRequest(r.Context(), r.PathValue("id"), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.cancelled", r.PathValue("id"), "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_CANCEL_FAILED", "could not cancel change request")
		return
	}
	writeJSON(w, r, http.StatusOK, cr)
}

func (s *Server) scheduleChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow schedule") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload changeRequestScheduleRequest
	if !decodeRequiredJSON(w, r, &payload, maxChangeRequestScheduleBodyBytes) {
		return
	}
	scheduledFor, err := time.Parse(time.RFC3339, payload.ScheduledFor)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "SCHEDULE_TIME_INVALID", "scheduledFor must be RFC3339", "scheduledFor")
		return
	}
	if !scheduledFor.After(time.Now().UTC()) {
		writeFieldError(w, r, http.StatusBadRequest, "SCHEDULE_TIME_NOT_FUTURE", "scheduledFor must be in the future", "scheduledFor")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.ScheduleChangeRequest(r.Context(), r.PathValue("id"), scheduledFor, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.schedule_created", r.PathValue("id"), "success", "", ""))
	if err != nil {
		s.writeWorkflowScheduleStoreError(w, r, err, "schedule", "CHANGE_REQUEST_SCHEDULE_FAILED", "could not schedule change request")
		return
	}
	writeJSON(w, r, http.StatusOK, cr)
}

func (s *Server) unscheduleChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow unschedule") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.UnscheduleChangeRequest(r.Context(), r.PathValue("id"), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.schedule_removed", r.PathValue("id"), "success", "", ""))
	if err != nil {
		s.writeWorkflowScheduleStoreError(w, r, err, "unschedule", "CHANGE_REQUEST_UNSCHEDULE_FAILED", "could not unschedule change request")
		return
	}
	writeJSON(w, r, http.StatusOK, cr)
}

func (s *Server) listScheduledChangeRequests(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	dueOnly, ok := strictOptionalBooleanQuery(w, r, "due")
	if !ok {
		return
	}
	requests, err := s.store.ListScheduledChangeRequests(r.Context(), dueOnly)
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_SCHEDULED_LIST_FAILED", "could not list scheduled change requests")
		return
	}
	writeJSON(w, r, http.StatusOK, requests)
}

func (s *Server) runDueChangeRequests(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow run-due") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.enableWorkflowScheduler {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.scheduler_run_started", "", "denied", "WORKFLOW_SCHEDULER_DISABLED", "workflow scheduler is disabled"))
		writeError(w, r, http.StatusConflict, "WORKFLOW_SCHEDULER_DISABLED", "workflow scheduler is disabled by configuration")
		return
	}
	requests, err := s.store.ListScheduledChangeRequests(r.Context(), true)
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_SCHEDULED_LIST_FAILED", "could not list due scheduled change requests")
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.scheduler_run_started", "", "success", "", ""))
	results := make([]map[string]any, 0, len(requests))
	allSucceeded := true
	for _, cr := range requests {
		executeKey := idempotencyKey + "-" + cr.ID
		req := r.Clone(r.Context())
		rec := httptestResponseRecorder{}
		ok := s.executeChangeRequestInternal(&rec, req, actor, cr.ID, executeKey, true)
		if !ok {
			allSucceeded = false
		}
		results = append(results, map[string]any{
			"changeRequestId": cr.ID,
			"success":         ok,
			"statusCode":      rec.statusCode,
		})
	}
	completionResult := "success"
	completionCode := ""
	completionMessage := ""
	if !allSucceeded {
		completionResult = "failure"
		completionCode = "SCHEDULED_EXECUTION_PARTIAL_FAILURE"
		completionMessage = "one or more due change requests did not execute successfully"
	}
	_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.scheduler_run_completed", "", completionResult, completionCode, completionMessage))
	writeJSON(w, r, http.StatusOK, map[string]any{"count": len(results), "results": results})
}

func (s *Server) executeChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow execute") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	s.executeChangeRequestInternal(w, r, actor, r.PathValue("id"), idempotencyKey, false)
}

func rejectWorkflowMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support malformed query strings", "query")
		return true
	}
	for field := range query {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters", field)
		return true
	}
	return false
}

func (s *Server) executeChangeRequestInternal(w http.ResponseWriter, r *http.Request, actor auth.Actor, changeRequestID string, idempotencyKey string, scheduledRun bool) bool {
	cr, err := s.store.GetChangeRequest(r.Context(), changeRequestID)
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return false
	}
	if !s.enableWorkflowDNSExecution {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "WORKFLOW_DNS_EXECUTION_DISABLED", "workflow DNS execution is disabled"))
		writeError(w, r, http.StatusConflict, "WORKFLOW_DNS_EXECUTION_DISABLED", "workflow DNS execution is disabled by configuration")
		return false
	}
	if !scheduledRun {
		if replay, replayErr := s.store.GetWorkflowExecutionByIdempotencyKey(r.Context(), idempotencyKey); replayErr == nil {
			if replay.ChangeRequestID != cr.ID || replay.Status != store.WorkflowExecutionOutboxSucceeded {
				message := "Idempotency-Key was already used for a workflow execution"
				_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT", message))
				writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT", message)
				return false
			}
			if cr.Status != models.ChangeRequestStatusSucceeded {
				message := "durable workflow execution replay is inconsistent with the change request state"
				_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "failure", "WORKFLOW_EXECUTION_REPLAY_INVALID", message))
				writeError(w, r, http.StatusInternalServerError, "WORKFLOW_EXECUTION_REPLAY_INVALID", message)
				return false
			}
			writeJSON(w, r, http.StatusOK, cr)
			return true
		} else if !errors.Is(replayErr, store.ErrNotFound) {
			s.writeStoreError(w, r, replayErr, "WORKFLOW_EXECUTION_IDEMPOTENCY_LOOKUP_FAILED", "could not inspect workflow execution idempotency")
			return false
		}
	}
	if s.requireAgentZoneDeliveryFences {
		message := "workflow DNS execution is unavailable while fenced Agent delivery is required"
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED", message))
		writeError(w, r, http.StatusConflict, "WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED", message)
		return false
	}
	if scheduledRun && cr.Status != models.ChangeRequestStatusScheduled {
		message := "scheduled batch execution requires the change request to remain Scheduled"
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "INVALID_CHANGE_REQUEST_STATE", message))
		writeError(w, r, http.StatusConflict, "INVALID_CHANGE_REQUEST_STATE", message)
		return false
	}
	if cr.ApprovalSummary != nil && !cr.ApprovalSummary.QuorumSatisfied {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "APPROVAL_QUORUM_NOT_MET", "approval quorum is not satisfied"))
		writeError(w, r, http.StatusConflict, "APPROVAL_QUORUM_NOT_MET", "approval quorum is not satisfied")
		return false
	}
	if err := workflow.CanExecute(cr.Status); err != nil {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "INVALID_CHANGE_REQUEST_STATE", err.Error()))
		writeError(w, r, http.StatusConflict, "INVALID_CHANGE_REQUEST_STATE", err.Error())
		return false
	}
	executionCondition := store.ExecutionStartCondition{ExpectedStatus: cr.Status}
	if cr.Status == models.ChangeRequestStatusScheduled {
		if cr.ScheduledFor == "" {
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "SCHEDULE_TIME_MISSING", "scheduled request has no scheduled time"))
			writeError(w, r, http.StatusConflict, "SCHEDULE_TIME_MISSING", "scheduled request has no scheduled time")
			return false
		}
		scheduledFor, err := time.Parse(time.RFC3339Nano, cr.ScheduledFor)
		if err != nil {
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "failure", "SCHEDULE_TIME_INVALID", "scheduled time is invalid"))
			writeError(w, r, http.StatusConflict, "SCHEDULE_TIME_INVALID", "scheduled time is invalid")
			return false
		}
		if scheduledFor.After(time.Now().UTC()) {
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "SCHEDULE_NOT_DUE", "scheduled request is not due"))
			writeError(w, r, http.StatusConflict, "SCHEDULE_NOT_DUE", "scheduled request is not due")
			return false
		}
		executionCondition.ExpectedScheduledFor = scheduledFor
	}
	plan, ok := s.planChangeRequest(w, r, cr)
	if !ok {
		return false
	}
	if err := multiRRSetAtomicityError(plan.Items); err != nil {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "DNS_MULTIRRSET_ATOMICITY_UNPROVEN", err.Error()))
		writeError(w, r, http.StatusConflict, "DNS_MULTIRRSET_ATOMICITY_UNPROVEN", "consistency-required multi-RRset changes are disabled until serving atomicity is proven")
		return false
	}
	if !plan.ValidationResult.Valid {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "failure", "CHANGE_REQUEST_VALIDATION_FAILED", "change request validation failed"))
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"validationResult": plan.ValidationResult})
		return false
	}
	if s.blockStaleDiffExecution && staleDiffDetected(cr, plan) {
		_, _ = s.store.MarkChangeRequestStale(r.Context(), cr.ID, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_blocked_stale_diff", cr.ID, "failure", "STALE_DIFF_DETECTED", "approved diff is stale"))
		writeError(w, r, http.StatusConflict, "STALE_DIFF_DETECTED", "approved diff is stale; resubmit the change request before execution")
		return false
	}

	start := models.ExecutionResult{
		ChangeRequestID: cr.ID,
		Type:            "execute",
		Status:          "started",
		Provider:        s.dnsProvider.Name(),
		StartedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		Message:         "workflow execution started",
	}
	desiredStates, err := s.workflowDesiredStateMutations(r.Context(), cr, plan.Items)
	if err != nil {
		s.writeDNSError(w, r, err, "WORKFLOW_DESIRED_STATE_PLAN_FAILED", "could not prepare workflow desired state")
		return false
	}
	if _, err := s.store.RecordExecutionStart(r.Context(), cr.ID, executionCondition, start, desiredStates, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_started", cr.ID, "success", "", "")); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "CHANGE_REQUEST_EXECUTION_CONFLICT", "change request execution eligibility changed before execution could start"))
		case errors.Is(err, store.ErrDuplicate):
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "denied", "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a workflow execution"))
		}
		s.writeWorkflowExecutionStartStoreError(w, r, err, "CHANGE_REQUEST_EXECUTION_START_FAILED", "could not start workflow execution")
		return false
	}
	outbox, err := s.store.GetWorkflowExecutionOutbox(r.Context(), cr.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "WORKFLOW_OUTBOX_GET_FAILED", "could not load durable workflow desired state")
		return false
	}
	if len(outbox.DesiredState) != len(plan.Items) {
		writeError(w, r, http.StatusInternalServerError, "WORKFLOW_OUTBOX_STATE_INVALID", "durable workflow desired state does not match the approved plan")
		return false
	}
	desiredStates = outbox.DesiredState
	if err := s.store.MarkWorkflowExecutionDispatching(r.Context(), cr.ID); err != nil {
		s.writeStoreError(w, r, err, "WORKFLOW_DISPATCH_START_FAILED", "could not start durable provider dispatch")
		return false
	}

	itemResults := make([]models.ExecutionItemResult, 0, len(plan.Items))
	providerName := s.dnsProvider.Name()
	for index, item := range plan.Items {
		applyResult, err := s.executeWorkflowItem(r.Context(), desiredStates[index], dns.ApplyOptions{
			DryRun:         false,
			CorrelationID:  requestID(r),
			IdempotencyKey: workflowProviderMutationIdempotencyKey(idempotencyKey, item.ID, index),
			Reason:         cr.Reason,
		})
		providerName = applyResult.Provider
		if providerName == "" {
			providerName = s.dnsProvider.Name()
		}
		if err != nil {
			outcomeUnknown := dns.IsMutationOutcomeUnknown(err)
			itemStatus := "failed"
			errorCode := "DNS_APPLY_FAILED"
			action := "change_request.execution_item_failed"
			if outcomeUnknown {
				itemStatus = "unknown"
				errorCode = "DNS_APPLY_OUTCOME_UNKNOWN"
				action = "change_request.execution_item_ambiguous"
			}
			failed := models.ExecutionItemResult{
				ItemID:    item.ID,
				Operation: string(item.Operation),
				Status:    itemStatus,
				Applied:   false,
				Message:   safeAuditMessage(err.Error()),
				Readback:  applyResult.Readback,
			}
			itemResults = append(itemResults, failed)
			result := models.ExecutionResult{
				ChangeRequestID: cr.ID,
				Type:            "execute",
				Status:          itemStatus,
				Provider:        providerName,
				StartedAt:       start.StartedAt,
				FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
				Message:         safeAuditMessage(err.Error()),
				ItemResults:     itemResults,
			}
			if outcomeUnknown {
				_, _ = s.store.RecordExecutionAmbiguous(r.Context(), cr.ID, result, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_ambiguous", cr.ID, "failure", errorCode, err.Error()))
				_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, action, cr.ID, "failure", errorCode, err.Error()))
				writeError(w, r, http.StatusBadGateway, errorCode, "DNS provider outcome is unknown; reconciliation is required before another change")
				return false
			}
			_, _ = s.store.RecordExecutionFailure(r.Context(), cr.ID, result, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_failed", cr.ID, "failure", errorCode, err.Error()))
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, action, cr.ID, "failure", errorCode, err.Error()))
			s.writeDNSError(w, r, err, "DNS_APPLY_FAILED", "could not execute workflow DNS change")
			return false
		}
		itemResults = append(itemResults, models.ExecutionItemResult{
			ItemID:    item.ID,
			Operation: string(item.Operation),
			Status:    applyResult.Status,
			Applied:   applyResult.Applied,
			Message:   applyResult.Message,
			Readback:  applyResult.Readback,
		})
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_item_succeeded", cr.ID, "success", "", ""))
	}
	result := models.ExecutionResult{
		ChangeRequestID: cr.ID,
		Type:            "execute",
		Status:          "succeeded",
		Provider:        providerName,
		StartedAt:       start.StartedAt,
		FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		Message:         "workflow execution succeeded",
		ItemResults:     itemResults,
	}
	updated, err := s.store.RecordExecutionSuccess(r.Context(), cr.ID, result, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_succeeded", cr.ID, "success", "", ""))
	if err != nil {
		_, _ = s.store.RecordExecutionAmbiguous(r.Context(), cr.ID, models.ExecutionResult{
			ChangeRequestID: cr.ID,
			Type:            "execute",
			Status:          "unknown",
			Provider:        s.dnsProvider.Name(),
			StartedAt:       start.StartedAt,
			FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			Message:         "provider applied but Manager finalization failed; reconciliation is required",
			ItemResults:     itemResults,
		}, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.execution_ambiguous", cr.ID, "failure", "EXECUTION_FINALIZE_FAILED", err.Error()))
		s.writeStoreError(w, r, err, "EXECUTION_FINALIZE_FAILED", "could not finalize workflow execution after provider apply")
		return false
	}
	writeJSON(w, r, http.StatusOK, updated)
	return true
}

func (s *Server) rollbackChangeRequest(w http.ResponseWriter, r *http.Request) {
	if rejectWorkflowMutationQuery(w, r, "workflow rollback") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	if !s.enableWorkflowRollback {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "WORKFLOW_ROLLBACK_DISABLED", "workflow rollback is disabled"))
		writeError(w, r, http.StatusConflict, "WORKFLOW_ROLLBACK_DISABLED", "workflow rollback is disabled by configuration")
		return
	}
	if s.requireAgentZoneDeliveryFences {
		message := "workflow rollback is unavailable while fenced Agent delivery is required"
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "WORKFLOW_ROLLBACK_AGENT_REQUIRED", message))
		writeError(w, r, http.StatusConflict, "WORKFLOW_ROLLBACK_AGENT_REQUIRED", message)
		return
	}
	if cr.Status != models.ChangeRequestStatusSucceeded && cr.Status != models.ChangeRequestStatusFailed {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "INVALID_CHANGE_REQUEST_STATE", "only succeeded or partially failed requests can be rolled back"))
		writeError(w, r, http.StatusConflict, "INVALID_CHANGE_REQUEST_STATE", "only succeeded or partially failed requests can be rolled back")
		return
	}
	if cr.RolledBackAt != "" || cr.Status == models.ChangeRequestStatusRolledBack {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "ROLLBACK_ALREADY_EXECUTED", "rollback has already been executed"))
		writeError(w, r, http.StatusConflict, "ROLLBACK_ALREADY_EXECUTED", "rollback has already been executed")
		return
	}
	plan, err := s.store.GetRollbackPlan(r.Context(), cr.ID)
	if err != nil {
		s.writeStoreError(w, r, err, "ROLLBACK_PLAN_GET_FAILED", "could not get rollback plan")
		return
	}
	if !plan.Supported {
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "ROLLBACK_UNSUPPORTED", plan.Reason))
		writeError(w, r, http.StatusConflict, "ROLLBACK_UNSUPPORTED", plan.Reason)
		return
	}
	if len(plan.Items) == 0 {
		writeError(w, r, http.StatusConflict, "ROLLBACK_PLAN_EMPTY", "rollback plan has no executable items")
		return
	}

	start := models.ExecutionResult{
		ChangeRequestID: cr.ID,
		Type:            "rollback",
		Status:          "started",
		Provider:        s.dnsProvider.Name(),
		StartedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		Message:         "workflow rollback started",
	}
	if _, err := s.store.RecordRollbackStart(r.Context(), cr.ID, start, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_started", cr.ID, "success", "", "")); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "CHANGE_REQUEST_ROLLBACK_CONFLICT", "change request rollback eligibility changed before rollback could start"))
		case errors.Is(err, store.ErrDuplicate):
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "denied", "CHANGE_REQUEST_ROLLBACK_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a workflow rollback"))
		}
		s.writeWorkflowRollbackStartStoreError(w, r, err, "CHANGE_REQUEST_ROLLBACK_START_FAILED", "could not start workflow rollback")
		return
	}

	var desiredStates []store.DesiredStateMutation
	itemResults := make([]models.ExecutionItemResult, 0, len(plan.Items))
	providerName := s.dnsProvider.Name()
	for idx, item := range plan.Items {
		if idx < len(cr.Items) {
			item.ID = cr.Items[idx].ID
		}
		providerKey := workflowProviderMutationIdempotencyKey(idempotencyKey, item.ID, idx)
		applyResult, desiredState, err := s.rollbackWorkflowItem(r.Context(), cr, item, desiredStates, dns.ApplyOptions{
			DryRun:         false,
			CorrelationID:  requestID(r),
			IdempotencyKey: providerKey,
			Reason:         "rollback " + cr.RequestNumber,
		})
		providerName = applyResult.Provider
		if providerName == "" {
			providerName = s.dnsProvider.Name()
		}
		if err != nil {
			errorCode := "DNS_ROLLBACK_FAILED"
			if dns.IsMutationOutcomeUnknown(err) {
				errorCode = "DNS_APPLY_OUTCOME_UNKNOWN"
			}
			itemResults = append(itemResults, models.ExecutionItemResult{
				ItemID:    item.ID,
				Operation: string(item.Operation),
				Status:    "failed",
				Applied:   false,
				Message:   safeAuditMessage(err.Error()),
				Readback:  applyResult.Readback,
			})
			result := models.ExecutionResult{
				ChangeRequestID: cr.ID,
				Type:            "rollback",
				Status:          "failed",
				Provider:        providerName,
				StartedAt:       start.StartedAt,
				FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
				Message:         safeAuditMessage(err.Error()),
				ItemResults:     itemResults,
			}
			_, _ = s.store.RecordRollbackFailure(r.Context(), cr.ID, result, desiredStates, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "failure", errorCode, err.Error()))
			_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_item_failed", cr.ID, "failure", errorCode, err.Error()))
			s.writeDNSError(w, r, err, "DNS_ROLLBACK_FAILED", "could not execute workflow rollback")
			return
		}
		desiredStates = append(desiredStates, desiredState)
		itemResults = append(itemResults, models.ExecutionItemResult{
			ItemID:    item.ID,
			Operation: string(item.Operation),
			Status:    applyResult.Status,
			Applied:   applyResult.Applied,
			Message:   applyResult.Message,
			Readback:  applyResult.Readback,
		})
		_, _ = s.store.AppendAudit(r.Context(), s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_item_succeeded", cr.ID, "success", "", ""))
	}
	result := models.ExecutionResult{
		ChangeRequestID: cr.ID,
		Type:            "rollback",
		Status:          "succeeded",
		Provider:        providerName,
		StartedAt:       start.StartedAt,
		FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		Message:         "workflow rollback succeeded",
		ItemResults:     itemResults,
	}
	updated, err := s.store.RecordRollbackSuccess(r.Context(), cr.ID, result, desiredStates, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_succeeded", cr.ID, "success", "", ""))
	if err != nil {
		_, _ = s.store.RecordRollbackFailure(r.Context(), cr.ID, models.ExecutionResult{
			ChangeRequestID: cr.ID,
			Type:            "rollback",
			Status:          "failed",
			Provider:        s.dnsProvider.Name(),
			StartedAt:       start.StartedAt,
			FinishedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			Message:         safeAuditMessage(err.Error()),
			ItemResults:     itemResults,
		}, desiredStates, s.workflowAuditEvent(r, actor, idempotencyKey, "change_request.rollback_failed", cr.ID, "failure", "DESIRED_STATE_ROLLBACK_FAILED", err.Error()))
		s.writeStoreError(w, r, err, "DESIRED_STATE_ROLLBACK_FAILED", "could not update desired state after rollback")
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) getChangeRequestDiff(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	cr, err := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
		return
	}
	if cr.Diff == nil {
		plan, ok := s.planChangeRequest(w, r, cr)
		if !ok {
			return
		}
		writeJSON(w, r, http.StatusOK, plan.Diff)
		return
	}
	writeJSON(w, r, http.StatusOK, cr.Diff)
}

func (s *Server) getChangeRequestRollbackPlan(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	rollbackPlan, err := s.store.GetRollbackPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		cr, crErr := s.store.GetChangeRequest(r.Context(), r.PathValue("id"))
		if crErr != nil {
			s.writeStoreError(w, r, crErr, "CHANGE_REQUEST_GET_FAILED", "could not get change request")
			return
		}
		plan, ok := s.planChangeRequest(w, r, cr)
		if !ok {
			return
		}
		writeJSON(w, r, http.StatusOK, plan.RollbackPlan)
		return
	}
	writeJSON(w, r, http.StatusOK, rollbackPlan)
}

type dnsActionRequest struct {
	Operation dns.Operation `json:"operation"`
	ZoneID    string        `json:"zoneId"`
	RecordID  string        `json:"recordId,omitempty"`
	Reason    string        `json:"reason,omitempty"`
}

type bootstrapRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type apiTokenCreateRequest struct {
	DisplayName string   `json:"displayName"`
	Scopes      []string `json:"scopes"`
	ExpiresAt   string   `json:"expiresAt"`
}

type authUserResponse struct {
	ID          string   `json:"id"`
	Username    string   `json:"username"`
	DisplayName string   `json:"displayName"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles"`
}

type loginResponse struct {
	Token     string           `json:"token"`
	TokenType string           `json:"tokenType"`
	ExpiresAt string           `json:"expiresAt"`
	Actor     auth.Actor       `json:"actor"`
	User      authUserResponse `json:"user"`
}

type apiTokenCreateResponse struct {
	Token    string         `json:"token"`
	APIToken store.APIToken `json:"apiToken"`
}

type changeRequestCreateRequest struct {
	Title       string                     `json:"title"`
	Description string                     `json:"description"`
	Reason      string                     `json:"reason"`
	TicketRef   string                     `json:"ticketRef"`
	ZoneID      string                     `json:"zoneId"`
	ZoneName    string                     `json:"zoneName"`
	Items       []models.ChangeRequestItem `json:"items"`
}

type changeRequestPatchRequest struct {
	Title       *string                     `json:"title,omitempty"`
	Description *string                     `json:"description,omitempty"`
	Reason      *string                     `json:"reason,omitempty"`
	TicketRef   *string                     `json:"ticketRef,omitempty"`
	ZoneID      *string                     `json:"zoneId,omitempty"`
	ZoneName    *string                     `json:"zoneName,omitempty"`
	Items       *[]models.ChangeRequestItem `json:"items,omitempty"`
}

type changeRequestDecisionNote string

const maxZoneCreateBodyBytes int64 = 16 * 1024
const maxZonePatchBodyBytes int64 = 16 * 1024
const maxRecordCreateBodyBytes int64 = 16 * 1024
const maxRecordPatchBodyBytes int64 = 16 * 1024
const maxDNSActionBodyBytes int64 = 16 * 1024
const maxChangeRequestCreateBodyBytes int64 = 64 * 1024
const maxChangeRequestPatchBodyBytes int64 = 64 * 1024
const maxChangeRequestDecisionBodyBytes int64 = 32 * 1024
const maxChangeRequestScheduleBodyBytes int64 = 32 * 1024

func (note *changeRequestDecisionNote) UnmarshalJSON(data []byte) error {
	if strings.TrimSpace(string(data)) == "null" {
		return errors.New("decision note must be a string")
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*note = changeRequestDecisionNote(value)
	return nil
}

type changeRequestDecisionRequest struct {
	Note changeRequestDecisionNote `json:"note"`
}

type changeRequestScheduleRequest struct {
	ScheduledFor string `json:"scheduledFor"`
}

func (request *changeRequestScheduleRequest) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("schedule request must be a JSON object")
	}

	seenScheduledFor := false
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return errors.New("schedule request member name must be a string")
		}
		if key != "scheduledFor" {
			return fmt.Errorf("unknown schedule request member %q", key)
		}
		if seenScheduledFor {
			return errors.New("duplicate scheduledFor member")
		}

		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("scheduledFor must be a string")
		}
		if err := json.Unmarshal(raw, &request.ScheduledFor); err != nil {
			return errors.New("scheduledFor must be a string")
		}
		seenScheduledFor = true
	}

	token, err = decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok = token.(json.Delim); !ok || delim != '}' {
		return errors.New("schedule request must end with a JSON object")
	}
	return nil
}

type httptestResponseRecorder struct {
	header     http.Header
	statusCode int
}

func (r *httptestResponseRecorder) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}

func (r *httptestResponseRecorder) WriteHeader(statusCode int) {
	r.statusCode = statusCode
}

func (r *httptestResponseRecorder) Write(data []byte) (int, error) {
	if r.statusCode == 0 {
		r.statusCode = http.StatusOK
	}
	return len(data), nil
}

func (s *Server) bootstrap(w http.ResponseWriter, r *http.Request) {
	if rejectBootstrapMutationQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	count, err := s.store.CountUsers(r.Context())
	if err != nil {
		s.logger.Error("count users failed", "error", err)
		writeError(w, r, http.StatusInternalServerError, "BOOTSTRAP_FAILED", "could not inspect users")
		return
	}
	if count > 0 {
		s.auditDenied(r, auth.SystemActor(), "auth.bootstrap.denied", "user", "", "BOOTSTRAP_DISABLED", "bootstrap is disabled after the first user exists")
		writeError(w, r, http.StatusConflict, "BOOTSTRAP_DISABLED", "bootstrap is disabled after the first user exists")
		return
	}

	var payload bootstrapRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	username := strings.ToLower(strings.TrimSpace(payload.Username))
	if username == "" {
		writeFieldError(w, r, http.StatusBadRequest, "USERNAME_REQUIRED", "username is required", "username")
		return
	}
	if !s.validatePasswordOrWrite(w, r, username, payload.Password) {
		return
	}
	passwordHash, algorithm, err := auth.HashPassword(payload.Password)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_INVALID", err.Error(), "password")
		return
	}
	user, err := s.store.CreateUser(r.Context(), store.UserCreate{
		Username:          username,
		DisplayName:       payload.DisplayName,
		Email:             payload.Email,
		PasswordHash:      passwordHash,
		PasswordAlgorithm: algorithm,
		Status:            "active",
		Roles:             []string{rbac.RolePlatformAdmin},
	}, s.auditEventForActor(r, auth.SystemActor(), idempotencyKey, "auth.bootstrap", "user", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "BOOTSTRAP_FAILED", "could not create bootstrap admin")
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"user": userResponse(user)})
}

func rejectBootstrapMutationQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "bootstrap mutation does not support query parameters; supply mutation fields in the JSON body when required", field)
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if rejectAuthSessionQuery(w, r) {
		return
	}
	var payload loginRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	if s.ldapLoginActive() {
		s.loginWithLDAP(w, r, payload)
		return
	}
	if !s.localPasswordLoginAvailable() {
		provider := strings.ToLower(strings.TrimSpace(s.identityProvider))
		s.auditDenied(r, auth.Actor{ID: "anonymous", Type: "anonymous", DisplayName: "Anonymous"}, "auth.login.provider_unavailable", "identity_provider", provider, "IDENTITY_PROVIDER_LOGIN_UNAVAILABLE", "local password login is unavailable for the active identity provider")
		writeError(w, r, http.StatusConflict, "IDENTITY_PROVIDER_LOGIN_UNAVAILABLE", "local password login is unavailable for the active identity provider")
		return
	}
	username := strings.ToLower(strings.TrimSpace(payload.Username))
	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err == nil && s.loginMaxFailedAttempts > 0 && user.FailedAttempts >= s.loginMaxFailedAttempts {
		if s.metrics != nil {
			s.metrics.IncAuthLogin("locked")
		}
		s.auditDenied(r, auth.Actor{ID: user.ID, Type: auth.ActorTypeUser, DisplayName: user.DisplayName}, "auth.login.locked", "user", user.ID, "ACCOUNT_LOCKED", "account is locked after too many failed login attempts")
		writeError(w, r, http.StatusLocked, "ACCOUNT_LOCKED", "account is locked after too many failed login attempts")
		return
	}
	if err != nil || user.Status != "active" || auth.VerifyPassword(payload.Password, user.PasswordHash, user.PasswordAlgorithm) != nil {
		if s.metrics != nil {
			s.metrics.IncAuthLogin("failure")
		}
		if user.ID != "" {
			_ = s.store.UpdateUserLogin(r.Context(), user.ID, false)
		}
		s.auditDenied(r, auth.Actor{ID: username, Type: auth.ActorTypeUser, DisplayName: username}, "auth.login.failed", "user", username, "INVALID_CREDENTIALS", "invalid credentials")
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid credentials")
		return
	}

	rawToken, tokenHash, tokenPrefix, err := auth.NewSessionToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TOKEN_CREATE_FAILED", "could not create session")
		return
	}
	expiresAt := time.Now().UTC().Add(s.sessionTTL)
	if _, err := s.store.CreateSession(r.Context(), store.SessionCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		UserID:      user.ID,
		ExpiresAt:   expiresAt,
	}); err != nil {
		s.writeStoreError(w, r, err, "TOKEN_CREATE_FAILED", "could not create session")
		return
	}
	_ = s.store.UpdateUserLogin(r.Context(), user.ID, true)
	if s.metrics != nil {
		s.metrics.IncAuthLogin("success")
	}
	actor := actorFromUser(user, nil)
	_, _ = s.store.AppendAudit(r.Context(), s.auditEventForActor(r, actor, "", "auth.login.success", "user", user.ID))
	writeJSON(w, r, http.StatusOK, loginResponse{
		Token:     rawToken,
		TokenType: "Bearer",
		ExpiresAt: expiresAt.Format(time.RFC3339Nano),
		Actor:     actor,
		User:      userResponse(user),
	})
}

func (s *Server) localPasswordLoginAvailable() bool {
	provider := strings.ToLower(strings.TrimSpace(s.identityProvider))
	return provider == "" || provider == "local"
}

func (s *Server) ldapLoginActive() bool {
	return strings.EqualFold(strings.TrimSpace(s.identityProvider), "ldap") && s.ldapEnabled && s.ldapAuthenticator != nil
}

func (s *Server) loginWithLDAP(w http.ResponseWriter, r *http.Request, payload loginRequest) {
	username := strings.ToLower(strings.TrimSpace(payload.Username))
	principal, err := s.ldapAuthenticator.Authenticate(r.Context(), username, payload.Password)
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncAuthLogin("failure")
		}
		s.auditDenied(r, auth.Actor{ID: username, Type: auth.ActorTypeUser, DisplayName: username}, "auth.login.ldap.failed", "user", username, "INVALID_CREDENTIALS", "invalid credentials")
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid credentials")
		return
	}
	if strings.TrimSpace(principal.Username) != "" {
		username = strings.ToLower(strings.TrimSpace(principal.Username))
	}
	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || user.Status != "active" {
		if s.metrics != nil {
			s.metrics.IncAuthLogin("failure")
		}
		s.auditDenied(r, auth.Actor{ID: username, Type: auth.ActorTypeUser, DisplayName: username}, "auth.login.ldap.unmapped", "user", username, "INVALID_CREDENTIALS", "invalid credentials")
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid credentials")
		return
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewSessionToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TOKEN_CREATE_FAILED", "could not create session")
		return
	}
	expiresAt := time.Now().UTC().Add(s.sessionTTL)
	if _, err := s.store.CreateSession(r.Context(), store.SessionCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		UserID:      user.ID,
		ExpiresAt:   expiresAt,
	}); err != nil {
		s.writeStoreError(w, r, err, "TOKEN_CREATE_FAILED", "could not create session")
		return
	}
	_ = s.store.UpdateUserLogin(r.Context(), user.ID, true)
	if s.metrics != nil {
		s.metrics.IncAuthLogin("success")
	}
	actor := actorFromUser(user, nil)
	_, _ = s.store.AppendAudit(r.Context(), s.auditEventForActor(r, actor, "", "auth.login.ldap.success", "user", user.ID))
	writeJSON(w, r, http.StatusOK, loginResponse{
		Token:     rawToken,
		TokenType: "Bearer",
		ExpiresAt: expiresAt.Format(time.RFC3339Nano),
		Actor:     actor,
		User:      userResponse(user),
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if rejectAuthSessionQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	rawToken := strings.TrimSpace(header[len("Bearer "):])
	_ = s.store.RevokeSessionByTokenHash(r.Context(), auth.HashBearerToken(rawToken))
	actor, _ := auth.ActorFromContext(r.Context())
	_, _ = s.store.AppendAudit(r.Context(), s.auditEventForActor(r, actor, "", "auth.logout", "session", actor.ID))
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if rejectAuthSessionQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	writeJSON(w, r, http.StatusOK, actor)
}

func rejectAuthSessionQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "auth session endpoints do not support query parameters; supply fields in the JSON body when required", field)
	return true
}

func (s *Server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityCredentialMutationQuery(w, r, "creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if actor.Type != auth.ActorTypeUser {
		if s.metrics != nil {
			s.metrics.IncAPIToken("denied")
		}
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "API tokens cannot create API tokens")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), userIDForActor(actor))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get actor user")
		return
	}
	var payload apiTokenCreateRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	scopes, ok := validateTokenScopes(w, r, actor, payload.Scopes)
	if !ok {
		return
	}
	var expiresAt *time.Time
	if strings.TrimSpace(payload.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(payload.ExpiresAt))
		if err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "TOKEN_EXPIRY_INVALID", "expiresAt must be RFC3339", "expiresAt")
			return
		}
		if !parsed.After(time.Now().UTC()) {
			writeFieldError(w, r, http.StatusBadRequest, "TOKEN_EXPIRY_INVALID", "expiresAt must be in the future", "expiresAt")
			return
		}
		if parsed.After(time.Now().UTC().Add(s.apiTokenMaxTTL)) {
			writeFieldError(w, r, http.StatusBadRequest, "TOKEN_EXPIRY_INVALID", "expiresAt exceeds maximum API token TTL", "expiresAt")
			return
		}
		expiresAt = &parsed
	} else if s.apiTokenDefaultTTL > 0 {
		defaultExpiry := time.Now().UTC().Add(s.apiTokenDefaultTTL)
		expiresAt = &defaultExpiry
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TOKEN_CREATE_FAILED", "could not create API token")
		return
	}
	displayName := strings.TrimSpace(payload.DisplayName)
	if displayName == "" {
		displayName = "API token"
	}
	token, err := s.store.CreateAPIToken(r.Context(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: displayName,
		OwnerUserID: user.ID,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
	}, s.auditEventForActor(r, actor, idempotencyKey, "auth.api_token.create", "api_token", ""))
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncAPIToken("failure")
		}
		s.writeStoreError(w, r, err, "TOKEN_CREATE_FAILED", "could not create API token")
		return
	}
	if s.metrics != nil {
		s.metrics.IncAPIToken("success")
	}
	writeJSON(w, r, http.StatusCreated, apiTokenCreateResponse{Token: rawToken, APIToken: token})
}

func (s *Server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "API token inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	tokens, err := s.store.ListAPITokens(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOKEN_LIST_FAILED", "could not list API tokens")
		return
	}
	writeJSON(w, r, http.StatusOK, tokens)
}

func (s *Server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityCredentialMutationQuery(w, r, "revocation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	token, err := s.store.RevokeAPIToken(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "auth.api_token.revoke", "api_token", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "TOKEN_REVOKE_FAILED", "could not revoke API token")
		return
	}
	writeJSON(w, r, http.StatusOK, token)
}

func actorFromUser(user store.AuthUser, scopes []string) auth.Actor {
	permissions := rbac.EffectivePermissions(user.Roles, scopes)
	return auth.Actor{
		ID:          user.ID,
		Type:        auth.ActorTypeUser,
		PrincipalID: user.ID,
		DisplayName: user.DisplayName,
		Roles:       append([]string{}, user.Roles...),
		Scopes:      append([]string{}, scopes...),
		Permissions: append([]string{}, permissions...),
	}
}

func userResponse(user store.AuthUser) authUserResponse {
	return authUserResponse{
		ID:          user.ID,
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Email:       user.Email,
		Roles:       append([]string(nil), user.Roles...),
	}
}

func userIDForActor(actor auth.Actor) string {
	if actor.Type == auth.ActorTypeUser {
		return actor.ID
	}
	if actor.PrincipalID != "" {
		return actor.PrincipalID
	}
	return ""
}

func validateTokenScopes(w http.ResponseWriter, r *http.Request, actor auth.Actor, requested []string) ([]string, bool) {
	scopes := make([]string, 0, len(requested))
	seen := map[string]struct{}{}
	hasDNS01ZoneScope := false
	hasDNS01AutomationScope := false
	for _, scope := range requested {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		if hasDNS01ZoneScopePrefix(scope) {
			zoneScope, ok := validateDNS01ZoneScope(w, r, actor, scope)
			if !ok {
				return nil, false
			}
			if _, ok := seen[zoneScope]; ok {
				continue
			}
			hasDNS01ZoneScope = true
			seen[zoneScope] = struct{}{}
			scopes = append(scopes, zoneScope)
			continue
		}
		if hasHexShieldScopePrefix(scope) {
			hexShieldScope, ok := validateHexShieldScope(w, r, actor, scope)
			if !ok {
				return nil, false
			}
			if _, ok := seen[hexShieldScope]; ok {
				continue
			}
			seen[hexShieldScope] = struct{}{}
			scopes = append(scopes, hexShieldScope)
			continue
		}
		if !rbac.IsKnownPermission(rbac.Permission(scope)) {
			writeFieldError(w, r, http.StatusBadRequest, "TOKEN_SCOPE_INVALID", "token scope is not recognized", "scopes")
			return nil, false
		}
		if !rbac.HasAnyRolePermission(actor.Roles, nil, rbac.Permission(scope)) {
			writeFieldError(w, r, http.StatusForbidden, "TOKEN_SCOPE_FORBIDDEN", "actor cannot grant a scope they do not have", "scopes")
			return nil, false
		}
		seen[scope] = struct{}{}
		scopes = append(scopes, scope)
		if isDNS01AutomationPermissionScope(scope) {
			hasDNS01AutomationScope = true
		}
	}
	if hasDNS01AutomationScope && !hasDNS01ZoneScope {
		writeFieldError(w, r, http.StatusBadRequest, "TOKEN_SCOPE_INVALID", "ACME DNS-01 automation scopes require at least one dns01:zone:<zone-name> scope", "scopes")
		return nil, false
	}
	return scopes, true
}

func isDNS01AutomationPermissionScope(scope string) bool {
	switch rbac.Permission(scope) {
	case rbac.PermissionDNS01Present, rbac.PermissionDNS01Cleanup, rbac.PermissionDNS01Check:
		return true
	default:
		return false
	}
}

func (s *Server) dnsProviderHealth(w http.ResponseWriter, r *http.Request) {
	if rejectDNSProviderReadQuery(w, r, "DNS provider health read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	result := s.dnsProvider.HealthCheck(r.Context())
	if s.metrics != nil {
		s.metrics.IncDNSOperation("health_check", result.Status)
	}
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) dnsProviderZones(w http.ResponseWriter, r *http.Request) {
	if rejectDNSProviderReadQuery(w, r, "DNS provider zone inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zones, err := s.dnsProvider.ListZones(r.Context())
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation("list_zones", "failure")
		}
		s.writeDNSError(w, r, err, "DNS_PROVIDER_LIST_FAILED", "could not list provider zones")
		return
	}
	if s.metrics != nil {
		s.metrics.IncDNSOperation("list_zones", "success")
	}
	writeJSON(w, r, http.StatusOK, zones)
}

func rejectDNSProviderReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	_, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters", "query")
	return true
}

func (s *Server) planDNSAction(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "DNS plan") {
		return
	}
	var payload dnsActionRequest
	if !decodeRequiredJSON(w, r, &payload, maxDNSActionBodyBytes) {
		return
	}

	correlationID := requestID(r)
	if err := s.directDNSApplyPolicy(r.Context(), payload); err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "denied")
		}
		errorCode := "DIRECT_DNS_APPLY_AGENT_REQUIRED"
		if errors.Is(err, store.ErrZoneChangeSetManaged) {
			errorCode = "ZONE_CHANGE_SET_REQUIRED"
		}
		actor, _ := auth.ActorFromContext(r.Context())
		_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, "", "dns.engine.plan.denied", payload.ZoneID, payload, "denied", errorCode, err.Error()))
		s.writeDNSError(w, r, err, errorCode, "direct DNS plan is not permitted for the configured Agent delivery boundary")
		return
	}
	result, err := s.executeDNSAction(r.Context(), payload, dns.ApplyOptions{
		DryRun:        true,
		CorrelationID: correlationID,
		Reason:        payload.Reason,
	})
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "failure")
		}
		s.writeDNSError(w, r, err, "DNS_PLAN_FAILED", "could not plan DNS provider action")
		return
	}
	if s.metrics != nil {
		s.metrics.IncDNSOperation(string(payload.Operation), "planned")
	}

	actor, _ := auth.ActorFromContext(r.Context())
	_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, "", "dns.engine.planned", result.ZoneName, result, "success", "", ""))
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) applyDNSAction(w http.ResponseWriter, r *http.Request) {
	if rejectDNSMutationQuery(w, r, "DNS apply") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var payload dnsActionRequest
	if !decodeRequiredJSON(w, r, &payload, maxDNSActionBodyBytes) {
		return
	}

	correlationID := requestID(r)
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.allowDirectDNSApply {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "denied")
		}
		_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.apply.denied", payload.ZoneID, payload, "denied", "DIRECT_DNS_APPLY_DISABLED", "direct DNS apply is disabled"))
		writeError(w, r, http.StatusConflict, "DIRECT_DNS_APPLY_DISABLED", "direct DNS apply is disabled; use the change workflow when it is available")
		return
	}
	if err := s.directDNSApplyPolicy(r.Context(), payload); err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "denied")
		}
		errorCode := "DIRECT_DNS_APPLY_AGENT_REQUIRED"
		if errors.Is(err, store.ErrZoneChangeSetManaged) {
			errorCode = "ZONE_CHANGE_SET_REQUIRED"
		}
		_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.apply.denied", payload.ZoneID, payload, "denied", errorCode, err.Error()))
		s.writeDNSError(w, r, err, errorCode, "direct DNS apply is not permitted for the configured Agent delivery boundary")
		return
	}
	plan, err := s.executeDNSAction(r.Context(), payload, dns.ApplyOptions{
		DryRun:        true,
		CorrelationID: correlationID,
		Reason:        payload.Reason,
	})
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "failure")
		}
		_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.failed", payload.ZoneID, payload, "failure", "DNS_PLAN_FAILED", err.Error()))
		s.writeDNSError(w, r, err, "DNS_PLAN_FAILED", "could not plan DNS provider action")
		return
	}
	_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.planned", plan.ZoneName, plan, "success", "", ""))

	result, err := s.executeDNSAction(r.Context(), payload, dns.ApplyOptions{
		DryRun:         false,
		CorrelationID:  correlationID,
		IdempotencyKey: idempotencyKey,
		Reason:         payload.Reason,
	})
	if err != nil {
		if s.metrics != nil {
			s.metrics.IncDNSOperation(string(payload.Operation), "failure")
		}
		failed := result
		errorCode := "DNS_APPLY_FAILED"
		if dns.IsMutationOutcomeUnknown(err) {
			errorCode = "DNS_APPLY_OUTCOME_UNKNOWN"
			failed.Status = "unknown"
			failed.Applied = false
			failed.Message = safeAuditMessage(err.Error())
		} else if failed.Status == "" {
			failed = plan
			failed.DryRun = false
			failed.Status = "failed"
			failed.Message = err.Error()
		}
		_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.failed", failed.ZoneName, failed, "failure", errorCode, err.Error()))
		s.writeDNSError(w, r, err, "DNS_APPLY_FAILED", "could not apply DNS provider action")
		return
	}

	if s.metrics != nil {
		s.metrics.IncDNSOperation(string(payload.Operation), "success")
	}
	_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, correlationID, idempotencyKey, "dns.engine.applied", result.ZoneName, result, "success", "", ""))
	writeJSON(w, r, http.StatusOK, result)
}

// directDNSApplyPolicy keeps the compatibility provider lane usable only for
// the explicit on-prem bootstrap operation when the profile requires signed,
// expiring Agent zone-delivery fences. Once steady-state delivery is enabled,
// normal zone and RRset publication must use the Agent path rather than a
// second Manager-side writer. Lab/developer profiles leave this policy off.
func (s *Server) directDNSApplyPolicy(ctx context.Context, payload dnsActionRequest) error {
	if !s.requireAgentZoneDeliveryFences {
		return nil
	}
	if payload.Operation != dns.OperationCreateZone {
		return store.ErrAgentZoneDeliveryRequired
	}
	managed, err := s.store.IsZoneChangeSetManaged(ctx, payload.ZoneID)
	if err != nil {
		return err
	}
	if managed {
		return store.ErrZoneChangeSetManaged
	}
	return nil
}

func (s *Server) exportEngineZone(w http.ResponseWriter, r *http.Request) {
	if rejectDNSProviderReadQuery(w, r, "DNS provider zone export") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone")
		return
	}
	export, err := s.dnsProvider.ExportZone(r.Context(), dns.CanonicalZoneName(zone.Name))
	if err != nil {
		var powerDNSError dns.PowerDNSError
		if errors.As(err, &powerDNSError) && powerDNSError.StatusCode == http.StatusNotFound {
			writeJSON(w, r, http.StatusOK, dns.ZoneExport{
				Provider: s.dnsProvider.Name(),
				ZoneName: dns.CanonicalZoneName(zone.Name),
				Format:   "bind-zone",
				Content:  "",
				At:       time.Now().UTC().Format(time.RFC3339Nano),
			})
			return
		}
		s.writeDNSError(w, r, err, "DNS_EXPORT_FAILED", "could not export zone from DNS provider")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	_, _ = s.store.AppendAudit(r.Context(), s.dnsAuditEventForActor(r, actor, requestID(r), "", "dns.engine.exported", export.ZoneName, export, "success", "", ""))
	writeJSON(w, r, http.StatusOK, export)
}

func (s *Server) executeDNSAction(ctx context.Context, payload dnsActionRequest, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if !opts.DryRun {
		zoneID := payload.ZoneID
		if zoneID == "" && payload.RecordID != "" {
			record, err := s.store.GetRecord(ctx, payload.RecordID)
			if err != nil {
				return dns.ApplyResult{}, err
			}
			zoneID = record.ZoneID
		}
		if zoneID != "" {
			managed, err := s.store.IsZoneChangeSetManaged(ctx, zoneID)
			if err != nil {
				return dns.ApplyResult{}, err
			}
			if managed {
				return dns.ApplyResult{}, store.ErrZoneChangeSetManaged
			}
		}
	}
	switch payload.Operation {
	case dns.OperationCreateZone:
		managerState, err := s.store.GetZoneDesiredState(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zone, err := s.providerZone(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderZoneMutation(ctx, payload.ZoneID, managerState.DesiredZoneHash, zone.Name, &zone, dns.OperationCreateZone, opts)
	case dns.OperationUpdateZone:
		managerState, err := s.store.GetZoneDesiredState(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zone, err := s.providerZone(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderZoneMutation(ctx, payload.ZoneID, managerState.DesiredZoneHash, zone.Name, &zone, dns.OperationUpdateZone, opts)
	case dns.OperationDeleteZone:
		managerState, err := s.store.GetZoneDesiredState(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zone, err := s.store.GetZone(ctx, payload.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderZoneMutation(ctx, payload.ZoneID, managerState.DesiredZoneHash, zone.Name, nil, dns.OperationDeleteZone, opts)
	case dns.OperationUpsertRecordSet:
		zoneID := payload.ZoneID
		if zoneID == "" {
			record, err := s.store.GetRecord(ctx, payload.RecordID)
			if err != nil {
				return dns.ApplyResult{}, err
			}
			zoneID = record.ZoneID
		}
		managerState, err := s.store.GetZoneDesiredState(ctx, zoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zone, recordSet, err := s.providerRecordSet(ctx, payload.RecordID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderRecordMutation(ctx, providerRecordMutation{
			zoneID:           zoneID,
			managerStateHash: managerState.DesiredZoneHash,
			zone:             zone,
			recordName:       recordSet.Name,
			recordType:       recordSet.Type,
			expected:         &recordSet,
		}, opts)
	case dns.OperationDeleteRecordSet:
		return s.applyProviderRecordMutation(ctx, payload.ZoneID, payload.RecordID, nil, opts)
	default:
		return dns.ApplyResult{}, fmt.Errorf("unsupported DNS operation %q", payload.Operation)
	}
}

func (s *Server) planChangeRequest(w http.ResponseWriter, r *http.Request, cr models.ChangeRequest) (workflow.AggregatePlanOutput, bool) {
	if len(cr.Items) == 0 {
		writeError(w, r, http.StatusBadRequest, "CHANGE_REQUEST_ITEMS_REQUIRED", "change request has no items")
		return workflow.AggregatePlanOutput{}, false
	}
	if len(cr.Items) > s.maxChangeItems {
		plan := workflow.BuildAggregatePlan(workflow.AggregatePlanInput{
			Plans:              nil,
			MaxItems:           s.maxChangeItems,
			ApprovalPolicy:     s.approvalPolicy,
			AutoApproveLowRisk: s.autoApproveLowRisk,
		})
		plan.ValidationResult.Errors = []models.ValidationIssue{{
			Code:    "MAX_CHANGE_ITEMS_EXCEEDED",
			Message: fmt.Sprintf("change request contains more than %d items", s.maxChangeItems),
			Field:   "items",
		}}
		plan.ValidationResult.Valid = false
		return plan, true
	}
	plans := make([]workflow.PlanOutput, 0, len(cr.Items))
	for _, item := range cr.Items {
		if item.ZoneID == "" {
			item.ZoneID = cr.ZoneID
		}
		if item.ZoneName == "" {
			item.ZoneName = cr.ZoneName
		}
		zone, record, records, ok := s.workflowCurrentState(w, r, item)
		if !ok {
			return workflow.AggregatePlanOutput{}, false
		}
		plans = append(plans, workflow.BuildPlan(workflow.PlanInput{
			Item:            item,
			Zone:            zone,
			Record:          record,
			ExistingRecords: records,
		}))
	}
	plan := workflow.BuildAggregatePlan(workflow.AggregatePlanInput{
		Plans:                     plans,
		MaxItems:                  s.maxChangeItems,
		ApprovalPolicy:            s.approvalPolicy,
		AutoApproveLowRisk:        s.autoApproveLowRisk,
		ExistingApprovalDecisions: cr.Approvals,
	})
	return plan, true
}

// multiRRSetAtomicityError identifies a change request that would require
// more than one distinct RRset in one zone to become visible as one serving
// change. The current PowerDNS path applies one RRset PATCH at a time and has
// no supported-profile all-or-none failure-injection proof, so this class is
// rejected before the first provider write. Multiple values within one RRset
// remain eligible because the provider operation is still one RRset replace.
func multiRRSetAtomicityError(items []models.ChangeRequestItem) error {
	zoneRRsets := make(map[string]map[string]struct{})
	for _, item := range items {
		if item.Operation != models.ChangeOperationUpsertRecord && item.Operation != models.ChangeOperationDeleteRecord {
			continue
		}
		name, recordType, ok := workflowRecordSetIdentity(item)
		if !ok {
			continue
		}
		zoneKey := strings.TrimSpace(item.ZoneID)
		zoneName := dns.CanonicalZoneName(item.ZoneName)
		if zoneName != "." {
			zoneKey = "name:" + zoneName
		} else if zoneKey != "" {
			zoneKey = "id:" + zoneKey
		} else {
			continue
		}
		if zoneRRsets[zoneKey] == nil {
			zoneRRsets[zoneKey] = make(map[string]struct{})
		}
		rrsetKey := dns.RecordSetKey(name, recordType)
		zoneRRsets[zoneKey][rrsetKey] = struct{}{}
		if len(zoneRRsets[zoneKey]) > 1 {
			return dns.MultiRRSetAtomicityError{ZoneName: zoneName, RRSetCount: len(zoneRRsets[zoneKey])}
		}
	}
	return nil
}

func workflowRecordSetIdentity(item models.ChangeRequestItem) (string, models.RecordType, bool) {
	if item.Record != nil {
		name := strings.TrimSpace(item.Record.Name)
		recordType := models.RecordType(strings.ToUpper(strings.TrimSpace(string(item.Record.Type))))
		if name != "" && recordType != "" {
			return name, recordType, true
		}
	}
	if item.Diff != nil {
		if record, ok := item.Diff.Before.(models.DNSRecord); ok {
			if strings.TrimSpace(record.Name) != "" && record.Type != "" {
				return record.Name, record.Type, true
			}
		}
		if record, ok := item.Diff.Before.(*models.DNSRecord); ok && record != nil {
			if strings.TrimSpace(record.Name) != "" && record.Type != "" {
				return record.Name, record.Type, true
			}
		}
	}
	return "", "", false
}

func (s *Server) workflowCurrentState(w http.ResponseWriter, r *http.Request, item models.ChangeRequestItem) (*models.Zone, *models.DNSRecord, []models.DNSRecord, bool) {
	var zone *models.Zone
	var record *models.DNSRecord
	var records []models.DNSRecord

	if item.RecordID != "" {
		existing, err := s.store.GetRecord(r.Context(), item.RecordID)
		if err != nil {
			s.writeStoreError(w, r, err, "RECORD_GET_FAILED", "could not get record for change request")
			return nil, nil, nil, false
		}
		record = &existing
		if item.ZoneID == "" {
			item.ZoneID = existing.ZoneID
		}
	}

	if item.ZoneID != "" {
		existingZone, err := s.store.GetZone(r.Context(), item.ZoneID)
		if err != nil {
			s.writeStoreError(w, r, err, "ZONE_GET_FAILED", "could not get zone for change request")
			return nil, nil, nil, false
		}
		zone = &existingZone
		zoneRecords, err := s.store.ListRecords(r.Context(), existingZone.ID)
		if err != nil {
			s.writeStoreError(w, r, err, "RECORD_LIST_FAILED", "could not list records for change request")
			return nil, nil, nil, false
		}
		records = zoneRecords
	}

	if zone == nil && item.ZoneName != "" && item.Operation != models.ChangeOperationCreateZone {
		zones, err := s.store.ListZones(r.Context())
		if err != nil {
			s.writeStoreError(w, r, err, "ZONE_LIST_FAILED", "could not list zones for change request")
			return nil, nil, nil, false
		}
		needle := strings.TrimSuffix(strings.ToLower(item.ZoneName), ".")
		for _, candidate := range zones {
			if strings.TrimSuffix(strings.ToLower(candidate.Name), ".") == needle {
				copy := candidate
				zone = &copy
				records, err = s.store.ListRecords(r.Context(), copy.ID)
				if err != nil {
					s.writeStoreError(w, r, err, "RECORD_LIST_FAILED", "could not list records for change request")
					return nil, nil, nil, false
				}
				break
			}
		}
	}

	return zone, record, records, true
}

func staleDiffDetected(cr models.ChangeRequest, plan workflow.AggregatePlanOutput) bool {
	if len(cr.Items) != len(plan.Items) {
		return true
	}
	for i := range cr.Items {
		stored := cr.Items[i].Diff
		current := plan.Items[i].Diff
		if stored == nil || current == nil {
			continue
		}
		if canonicalJSON(stored.Before) != canonicalJSON(current.Before) {
			return true
		}
	}
	return false
}

func canonicalJSON(value any) string {
	if value == nil {
		return "null"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

func workflowProviderMutationIdempotencyKey(workflowKey string, itemID string, index int) string {
	if workflowKey == "" {
		return ""
	}
	itemID = strings.TrimSpace(itemID)
	if itemID == "" {
		itemID = fmt.Sprintf("%d", index+1)
	}
	key := workflowKey + ":item:" + itemID
	if utf8.RuneCountInString(key) <= maxZoneProviderMutationIdempotencyKeyLength {
		return key
	}
	digest := sha256.Sum256([]byte(key))
	return "workflow-item-sha256:" + hex.EncodeToString(digest[:])
}

const maxZoneProviderMutationIdempotencyKeyLength = 512

func (s *Server) workflowDesiredStateMutations(ctx context.Context, cr models.ChangeRequest, items []models.ChangeRequestItem) ([]store.DesiredStateMutation, error) {
	mutations := make([]store.DesiredStateMutation, 0, len(items))
	for _, item := range items {
		mutation, err := s.workflowDesiredStateMutation(ctx, cr, item)
		if err != nil {
			return nil, err
		}
		mutations = append(mutations, mutation)
	}
	return mutations, nil
}

func (s *Server) workflowDesiredStateMutation(ctx context.Context, cr models.ChangeRequest, item models.ChangeRequestItem) (store.DesiredStateMutation, error) {
	switch item.Operation {
	case models.ChangeOperationCreateZone:
		if item.Zone == nil {
			return store.DesiredStateMutation{}, fmt.Errorf("zone payload is required")
		}
		zone := store.ZoneCreate{
			Name:       dns.CanonicalZoneName(item.Zone.Name),
			Type:       item.Zone.Type,
			Status:     models.ZoneStatusActive,
			DefaultTTL: item.Zone.DefaultTTL,
			Owner:      item.Zone.Owner,
		}
		if zone.Type == "" {
			zone.Type = models.ZoneTypePrimary
		}
		if zone.DefaultTTL == 0 {
			zone.DefaultTTL = 300
		}
		return store.DesiredStateMutation{Operation: item.Operation, Zone: &zone}, nil
	case models.ChangeOperationUpdateZone:
		if item.ZoneID == "" {
			return store.DesiredStateMutation{}, fmt.Errorf("zoneId is required")
		}
		return store.DesiredStateMutation{Operation: item.Operation, ZoneID: item.ZoneID, ZonePatch: zonePatchFromPayload(item.Zone)}, nil
	case models.ChangeOperationDeleteZone:
		return store.DesiredStateMutation{}, dns.ErrNotImplemented
	case models.ChangeOperationUpsertRecord:
		if item.Record == nil {
			return store.DesiredStateMutation{}, fmt.Errorf("record payload is required")
		}
		zoneID := item.ZoneID
		if zoneID == "" {
			zoneID = cr.ZoneID
		}
		if zoneID == "" {
			return store.DesiredStateMutation{}, fmt.Errorf("zoneId is required")
		}
		zone, err := s.store.GetZone(ctx, zoneID)
		if err != nil {
			return store.DesiredStateMutation{}, err
		}
		record := store.RecordCreate{
			Name: item.Record.Name, Type: item.Record.Type, TTL: item.Record.TTL,
			Value: item.Record.Value, Status: item.Record.Status, Owner: item.Record.Owner,
		}
		if record.TTL == 0 {
			record.TTL = zone.DefaultTTL
		}
		if record.Status == "" {
			record.Status = models.RecordStatusActive
		}
		return store.DesiredStateMutation{Operation: item.Operation, ZoneID: zone.ID, RecordID: item.RecordID, Record: &record}, nil
	case models.ChangeOperationDeleteRecord:
		if item.RecordID == "" {
			return store.DesiredStateMutation{}, fmt.Errorf("recordId is required")
		}
		record, err := s.store.GetRecord(ctx, item.RecordID)
		if err != nil {
			return store.DesiredStateMutation{}, err
		}
		return store.DesiredStateMutation{
			Operation: item.Operation, ZoneID: record.ZoneID, RecordID: record.ID,
			Record: &store.RecordCreate{Name: record.Name, Type: record.Type, TTL: record.TTL, Value: record.Value},
		}, nil
	default:
		return store.DesiredStateMutation{}, fmt.Errorf("unsupported workflow operation %q", item.Operation)
	}
}

func (s *Server) executeWorkflowItem(ctx context.Context, desiredState store.DesiredStateMutation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if !opts.DryRun && desiredState.ZoneID != "" {
		managed, err := s.store.IsZoneChangeSetManaged(ctx, desiredState.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		if managed {
			return dns.ApplyResult{}, store.ErrZoneChangeSetManaged
		}
	}
	switch desiredState.Operation {
	case models.ChangeOperationCreateZone:
		if desiredState.Zone == nil {
			return dns.ApplyResult{}, fmt.Errorf("zone payload is required")
		}
		if desiredState.ZoneID == "" {
			return dns.ApplyResult{}, errors.New("durable create-zone desired state is missing the Manager zone identity")
		}
		expected := dns.Zone{
			Name: desiredState.Zone.Name, Kind: desiredState.Zone.Type, DefaultTTL: desiredState.Zone.DefaultTTL,
		}
		managerState, err := s.store.GetZoneDesiredState(ctx, desiredState.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderZoneMutation(ctx, desiredState.ZoneID, managerState.DesiredZoneHash, expected.Name, &expected, dns.OperationCreateZone, opts)
	case models.ChangeOperationUpdateZone:
		managerState, err := s.store.GetZoneDesiredState(ctx, desiredState.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zone, err := s.providerZone(ctx, desiredState.ZoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		return s.executeAndVerifyProviderZoneMutation(ctx, desiredState.ZoneID, managerState.DesiredZoneHash, zone.Name, &zone, dns.OperationUpdateZone, opts)
	case models.ChangeOperationDeleteZone:
		return dns.ApplyResult{}, dns.ErrNotImplemented
	case models.ChangeOperationUpsertRecord:
		if desiredState.Record == nil {
			return dns.ApplyResult{}, fmt.Errorf("record payload is required")
		}
		return s.applyWorkflowProviderRecordMutation(ctx, desiredState.ZoneID, desiredState.RecordID, desiredState.Record, opts)
	case models.ChangeOperationDeleteRecord:
		return s.applyWorkflowProviderRecordMutation(ctx, desiredState.ZoneID, desiredState.RecordID, nil, opts)
	default:
		return dns.ApplyResult{}, fmt.Errorf("unsupported workflow operation %q", desiredState.Operation)
	}
}

func (s *Server) verifyWorkflowZoneMutation(ctx context.Context, result dns.ApplyResult, mutationErr error, expected dns.Zone, expectedHash string, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if mutationErr != nil || opts.DryRun {
		return result, mutationErr
	}
	readback := &models.ProviderReadbackEvidence{
		Status:       "unavailable",
		Scope:        "zone",
		ZoneName:     dns.CanonicalZoneName(expected.Name),
		ExpectedHash: expectedHash,
	}
	observed, err := s.dnsProvider.ReadZone(ctx, expected.Name)
	if err != nil {
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider zone read-back is unavailable for %s", readback.ZoneName)}
	}
	readback.ObservedSerial = observed.Serial
	readback.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	observedHash, hashErr := dns.CanonicalZoneMetadataHash(observed)
	if hashErr == nil {
		readback.ObservedHash = observedHash
	}
	if observed.Serial <= 0 {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider zone read-back lacks serial evidence for %s", readback.ZoneName)}
	}
	if hashErr != nil || observed.Name != dns.CanonicalZoneName(expected.Name) || observed.Kind != expected.Kind {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider zone read-back did not match intended metadata for %s", readback.ZoneName)}
	}
	readback.Status = "verified"
	result.Readback = readback
	return result, nil
}

func (s *Server) executeAndVerifyProviderZoneMutation(ctx context.Context, zoneID string, managerStateHash string, zoneName string, expected *dns.Zone, operation dns.Operation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	zoneName = dns.CanonicalZoneName(zoneName)
	managerZone, err := s.store.GetZone(ctx, zoneID)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	managerZoneMetadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: managerZone.Name, Kind: managerZone.Type})
	if err != nil {
		return dns.ApplyResult{}, err
	}
	var expectedHash string
	if expected == nil {
		expectedHash, err = dns.CanonicalZoneAbsenceHash(zoneName)
	} else {
		expectedHash, err = dns.CanonicalZoneMetadataHash(*expected)
	}
	if err != nil {
		return dns.ApplyResult{}, err
	}
	if opts.DryRun {
		return s.executeProviderZoneMutation(ctx, zoneName, expected, operation, opts)
	}
	attempt, err := s.store.BeginZoneProviderMutation(ctx, store.ZoneProviderMutationStart{
		ZoneID: zoneID, ZoneName: zoneName, Provider: s.dnsProvider.Name(), Operation: string(operation),
		Lane: providerMutationLane(opts), Scope: store.ZoneProviderMutationScopeZone, ManagerStateHash: managerStateHash,
		ManagerZoneMetadataHash: managerZoneMetadataHash, ExpectedStateHash: expectedHash,
		IdempotencyKey: providerZoneMutationIdempotencyKey(operation, opts.IdempotencyKey),
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.started", zoneID, "success", ""))
	if err != nil {
		return dns.ApplyResult{}, err
	}
	if attempt.Replayed {
		replayed := replayedProviderZoneMutationResult(attempt, expectedHash)
		return s.attachZoneResolverCacheInvalidation(ctx, replayed, attempt, zoneID, zoneName, managerZone.DefaultTTL, opts), nil
	}
	result, mutationErr := s.executeProviderZoneMutation(ctx, zoneName, expected, operation, opts)
	if mutationErr != nil {
		if errors.Is(mutationErr, dns.ErrCatalogZoneMutation) || errors.Is(mutationErr, dns.ErrMultiRRSetAtomicityUnproven) {
			errorCode := "DNS_CATALOG_ZONE_DISABLED"
			if errors.Is(mutationErr, dns.ErrMultiRRSetAtomicityUnproven) {
				errorCode = "DNS_MULTIRRSET_ATOMICITY_UNPROVEN"
			}
			_, finishErr := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
				Status: store.ZoneProviderMutationFailed, ErrorCode: errorCode,
			}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.failed", zoneID, "failure", errorCode))
			if finishErr != nil {
				return result, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
			}
			return result, mutationErr
		}
		s.logger.Error("DNS provider mutation failed after dispatch",
			"error", safeAuditMessage(mutationErr.Error()), "zone_id", zoneID, "operation", operation)
		return s.quarantineProviderMutation(ctx, attempt, result, opts, "DNS_PROVIDER_DISPATCH_OUTCOME_UNKNOWN")
	}
	var verified dns.ApplyResult
	var verifyErr error
	if expected == nil {
		verified, verifyErr = s.verifyProviderZoneDeletion(ctx, result, zoneName, expectedHash)
	} else {
		verified, verifyErr = s.verifyWorkflowZoneMutation(ctx, result, nil, *expected, expectedHash, opts)
	}
	if verifyErr != nil || verified.Readback == nil || verified.Readback.ObservedHash != expectedHash {
		return s.quarantineProviderMutation(ctx, attempt, verified, opts, "DNS_APPLY_OUTCOME_UNKNOWN")
	}
	_, finishErr := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationSucceeded, ObservedStateHash: verified.Readback.ObservedHash,
		ObservedSerial: verified.Readback.ObservedSerial,
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.succeeded", zoneID, "success", ""))
	if finishErr != nil {
		return verified, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
	}
	return s.attachZoneResolverCacheInvalidation(ctx, verified, attempt, zoneID, zoneName, managerZone.DefaultTTL, opts), nil
}

func providerZoneMutationIdempotencyKey(operation dns.Operation, key string) string {
	if key == "" {
		return ""
	}
	scoped := "zone:" + strings.TrimSpace(string(operation)) + ":" + key
	if utf8.RuneCountInString(scoped) <= maxZoneProviderMutationIdempotencyKeyLength {
		return scoped
	}
	digest := sha256.Sum256([]byte(scoped))
	return "zone-sha256:" + hex.EncodeToString(digest[:])
}

func replayedProviderZoneMutationResult(attempt store.ZoneProviderMutationAttempt, expectedHash string) dns.ApplyResult {
	operation := dns.Operation(attempt.Operation)
	return dns.ApplyResult{
		Provider:  attempt.Provider,
		Operation: operation,
		ZoneName:  dns.CanonicalZoneName(attempt.ZoneName),
		Applied:   true,
		Status:    "applied",
		Message:   "verified provider mutation retained",
		Diff:      dns.NewDiff(attempt.Provider, operation, attempt.ZoneName),
		At:        attempt.FinishedAt,
		Readback: &models.ProviderReadbackEvidence{
			Status:         "verified",
			Scope:          store.ZoneProviderMutationScopeZone,
			ZoneName:       dns.CanonicalZoneName(attempt.ZoneName),
			ExpectedHash:   expectedHash,
			ObservedHash:   attempt.ObservedStateHash,
			ObservedSerial: attempt.ObservedSerial,
		},
	}
}

func (s *Server) executeProviderZoneMutation(ctx context.Context, zoneName string, expected *dns.Zone, operation dns.Operation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	switch operation {
	case dns.OperationCreateZone:
		if expected == nil {
			return dns.ApplyResult{}, errors.New("create zone requires expected state")
		}
		return s.dnsProvider.CreateZone(ctx, *expected, opts)
	case dns.OperationUpdateZone:
		if expected == nil {
			return dns.ApplyResult{}, errors.New("update zone requires expected state")
		}
		return s.dnsProvider.UpdateZone(ctx, *expected, opts)
	case dns.OperationDeleteZone:
		return s.dnsProvider.DeleteZone(ctx, zoneName, opts)
	default:
		return dns.ApplyResult{}, fmt.Errorf("unsupported provider zone mutation %q", operation)
	}
}

func (s *Server) verifyProviderZoneDeletion(ctx context.Context, result dns.ApplyResult, zoneName string, expectedHash string) (dns.ApplyResult, error) {
	readback := &models.ProviderReadbackEvidence{
		Status: "unavailable", Scope: "zone", ZoneName: zoneName, ExpectedHash: expectedHash,
	}
	zones, err := s.dnsProvider.ListZones(ctx)
	if err != nil {
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider zone-deletion read-back is unavailable for %s", zoneName)}
	}
	readback.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	for _, zone := range zones {
		if dns.CanonicalZoneName(zone.Name) != zoneName {
			continue
		}
		readback.Status = "mismatch"
		readback.ObservedSerial = zone.Serial
		readback.ObservedHash, _ = dns.CanonicalZoneMetadataHash(zone)
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider still returns deleted zone %s", zoneName)}
	}
	readback.Status = "verified"
	readback.ObservedHash = expectedHash
	result.Readback = readback
	return result, nil
}

func (s *Server) applyWorkflowProviderRecordMutation(ctx context.Context, zoneID string, recordID string, desired *store.RecordCreate, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	return s.applyProviderRecordMutationWithProjection(ctx, zoneID, recordID, desired, nil, opts)
}

func (s *Server) executeAndVerifyProviderRecordMutation(ctx context.Context, mutation providerRecordMutation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	expected, err := canonicalProviderRecordSet(mutation.expected)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	expectedHash, err := dns.CanonicalRecordSetStateHash(mutation.zone.Name, mutation.recordName, mutation.recordType, expected)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	if opts.DryRun {
		return s.executeProviderRecordMutation(ctx, mutation, opts)
	}
	managerZoneMetadataHash, err := dns.CanonicalZoneMetadataHash(mutation.zone)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	if err := s.requireProviderZonePublishedForRecordMutation(ctx, mutation); err != nil {
		return dns.ApplyResult{}, err
	}
	if s.enableResolverCacheInvalidation {
		mutation.clientCacheTTL = s.readProviderPreviousCacheTTL(ctx, mutation)
	}
	attempt, err := s.store.BeginZoneProviderMutation(ctx, store.ZoneProviderMutationStart{
		ZoneID: mutation.zoneID, ZoneName: mutation.zone.Name, Provider: s.dnsProvider.Name(),
		Operation: providerRecordMutationOperation(mutation), Scope: store.ZoneProviderMutationScopeRRSet,
		Lane:       providerMutationLane(opts),
		RecordName: mutation.recordName, RecordType: mutation.recordType,
		ManagerStateHash: mutation.managerStateHash, ManagerZoneMetadataHash: managerZoneMetadataHash,
		ExpectedStateHash: expectedHash,
		IdempotencyKey:    providerRecordMutationIdempotencyKey(providerRecordMutationOperation(mutation), mutation.recordName, mutation.recordType, opts.IdempotencyKey),
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.started", mutation.zoneID, "success", ""))
	if err != nil {
		return dns.ApplyResult{}, err
	}
	if attempt.Replayed {
		replayed := replayedProviderRecordMutationResult(attempt, mutation, expectedHash)
		return s.attachRecordResolverCacheInvalidation(ctx, replayed, attempt, mutation, opts), nil
	}
	result, err := s.executeProviderRecordMutation(ctx, mutation, opts)
	if err != nil {
		if errors.Is(err, dns.ErrCatalogZoneMutation) {
			_, finishErr := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
				Status: store.ZoneProviderMutationFailed, ErrorCode: "DNS_CATALOG_ZONE_DISABLED",
			}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.failed", mutation.zoneID, "failure", "DNS_CATALOG_ZONE_DISABLED"))
			if finishErr != nil {
				return result, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
			}
			return result, err
		}
		s.logger.Error("DNS provider mutation failed after dispatch",
			"error", safeAuditMessage(err.Error()), "zone_id", mutation.zoneID, "operation", providerRecordMutationOperation(mutation))
		return s.quarantineProviderMutation(ctx, attempt, result, opts, "DNS_PROVIDER_DISPATCH_OUTCOME_UNKNOWN")
	}
	verified, verifyErr := s.verifyProviderRecordMutation(ctx, result, mutation, expected, expectedHash)
	if verifyErr != nil {
		return s.quarantineProviderMutation(ctx, attempt, verified, opts, "DNS_APPLY_OUTCOME_UNKNOWN")
	}
	if verified.Readback == nil || verified.Readback.ObservedHash != expectedHash {
		return s.quarantineProviderMutation(ctx, attempt, verified, opts, "DNS_APPLY_OUTCOME_UNKNOWN")
	}
	_, finishErr := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationSucceeded, ObservedStateHash: verified.Readback.ObservedHash,
		ObservedSerial: verified.Readback.ObservedSerial,
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.succeeded", mutation.zoneID, "success", ""))
	if finishErr != nil {
		return verified, dns.MutationOutcomeUnknownError{Cause: errors.New("provider mutation ledger finalization failed; reconciliation is required")}
	}
	return s.attachRecordResolverCacheInvalidation(ctx, verified, attempt, mutation, opts), nil
}

func (s *Server) requireProviderZonePublishedForRecordMutation(ctx context.Context, mutation providerRecordMutation) error {
	zones, err := s.dnsProvider.ListZones(ctx)
	if err != nil {
		return err
	}
	expectedZoneName := dns.CanonicalZoneName(mutation.zone.Name)
	for _, zone := range zones {
		if dns.CanonicalZoneName(zone.Name) == expectedZoneName {
			return nil
		}
	}
	return dns.ProviderZoneNotPublishedError{ZoneName: mutation.zone.Name}
}

func replayedProviderRecordMutationResult(attempt store.ZoneProviderMutationAttempt, mutation providerRecordMutation, expectedHash string) dns.ApplyResult {
	operation := dns.Operation(providerRecordMutationOperation(mutation))
	return dns.ApplyResult{
		Provider:  attempt.Provider,
		Operation: operation,
		ZoneName:  dns.CanonicalZoneName(attempt.ZoneName),
		Applied:   true,
		Status:    "applied",
		Message:   "verified provider mutation retained",
		Diff:      dns.NewDiff(attempt.Provider, operation, attempt.ZoneName),
		At:        attempt.FinishedAt,
		Readback: &models.ProviderReadbackEvidence{
			Status:         "verified",
			Scope:          store.ZoneProviderMutationScopeRRSet,
			ZoneName:       dns.CanonicalZoneName(attempt.ZoneName),
			RecordName:     dns.RelativeRecordName(mutation.recordName),
			RecordType:     mutation.recordType,
			ExpectedHash:   expectedHash,
			ObservedHash:   attempt.ObservedStateHash,
			ObservedSerial: attempt.ObservedSerial,
		},
	}
}

func providerRecordMutationIdempotencyKey(operation string, recordName string, recordType models.RecordType, key string) string {
	if key == "" {
		return ""
	}
	scoped := "record:" + strings.TrimSpace(operation) + ":" + dns.RelativeRecordName(recordName) + ":" + strings.ToUpper(strings.TrimSpace(string(recordType))) + ":" + key
	if utf8.RuneCountInString(scoped) <= maxZoneProviderMutationIdempotencyKeyLength {
		return scoped
	}
	digest := sha256.Sum256([]byte(scoped))
	return "record-sha256:" + hex.EncodeToString(digest[:])
}

func (s *Server) quarantineProviderMutation(ctx context.Context, attempt store.ZoneProviderMutationAttempt, result dns.ApplyResult, opts dns.ApplyOptions, errorCode string) (dns.ApplyResult, error) {
	observedHash, observedSerial := providerMutationQuarantineEvidence(attempt, result)
	_, finishErr := s.store.FinishZoneProviderMutation(ctx, attempt.ID, store.ZoneProviderMutationFinish{
		Status: store.ZoneProviderMutationAmbiguous, ObservedStateHash: observedHash,
		ObservedSerial: observedSerial, ErrorCode: errorCode,
	}, s.zoneProviderMutationEvent(ctx, opts, "zone.provider_mutation.ambiguous", attempt.ZoneID, "failure", errorCode))
	if finishErr != nil {
		s.logger.Error("could not quarantine provider mutation", "error", safeAuditMessage(finishErr.Error()), "zone_id", attempt.ZoneID)
	}
	return result, dns.MutationOutcomeUnknownError{Cause: errors.New("DNS provider mutation outcome is unknown; reconciliation is required")}
}

func providerMutationQuarantineEvidence(attempt store.ZoneProviderMutationAttempt, result dns.ApplyResult) (string, int64) {
	if result.Readback == nil || result.Readback.ObservedHash == "" || result.Readback.ObservedSerial < 0 {
		return "", 0
	}
	if result.Readback.ObservedSerial == 0 && dns.Operation(attempt.Operation) != dns.OperationDeleteZone {
		return "", 0
	}
	return result.Readback.ObservedHash, result.Readback.ObservedSerial
}

func providerRecordMutationOperation(mutation providerRecordMutation) string {
	if mutation.expected == nil {
		return string(dns.OperationDeleteRecordSet)
	}
	return string(dns.OperationUpsertRecordSet)
}

func providerMutationLane(opts dns.ApplyOptions) string {
	if strings.EqualFold(strings.TrimSpace(opts.ProviderMutationLane), store.ZoneProviderMutationLaneACMEDNS01) {
		return store.ZoneProviderMutationLaneACMEDNS01
	}
	return store.ZoneProviderMutationLaneHuman
}

func (s *Server) zoneProviderMutationEvent(ctx context.Context, opts dns.ApplyOptions, action string, zoneID string, result string, errorCode string) audit.Event {
	actor, ok := auth.ActorFromContext(ctx)
	if !ok {
		actor = auth.SystemActor()
	}
	eventType := "dns_provider_mutation"
	// ACME DNS-01 is a deliberately narrow machine lane. Keep its provider
	// dispatch evidence distinguishable from human/workflow DNS mutations so
	// audit consumers cannot mistake temporary TXT proof publication for
	// application certificate issuance or ordinary record administration.
	if providerMutationLane(opts) == store.ZoneProviderMutationLaneACMEDNS01 {
		eventType = "acme_dns01_provider_mutation"
	}
	providerActorUserID := actorUserID(actor)
	if actor.Type == auth.ActorTypeAPIToken {
		providerActorUserID = actor.PrincipalID
	}
	return audit.Event{
		CorrelationID: opts.CorrelationID, EventType: eventType,
		ActorUserID: providerActorUserID, ActorID: actor.ID, ActorType: actor.Type, ActorDisplayName: actor.DisplayName,
		Action: action, ObjectType: "zone", ObjectID: zoneID, IdempotencyKey: opts.IdempotencyKey,
		Result: result, ErrorCode: errorCode,
	}
}

func (s *Server) verifyProviderRecordMutation(ctx context.Context, result dns.ApplyResult, mutation providerRecordMutation, expected *dns.RecordSet, expectedHash string) (dns.ApplyResult, error) {
	readback := &models.ProviderReadbackEvidence{
		Status:       "unavailable",
		Scope:        "rrset",
		ZoneName:     mutation.zone.Name,
		RecordName:   dns.RelativeRecordName(mutation.recordName),
		RecordType:   mutation.recordType,
		ExpectedHash: expectedHash,
	}
	observedZone, readErr := s.dnsProvider.ReadZone(ctx, mutation.zone.Name)
	if readErr != nil {
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back is unavailable for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	readback.ObservedSerial = observedZone.Serial
	readback.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if observedZone.Serial <= 0 {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back lacks zone serial evidence for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	matching := make([]dns.RecordSet, 0, 1)
	for _, candidate := range observedZone.Records {
		if dns.RecordSetKey(candidate.Name, candidate.Type) == dns.RecordSetKey(mutation.recordName, mutation.recordType) {
			canonical, canonicalErr := dns.CanonicalizeReadbackRecordSet(candidate)
			if canonicalErr != nil {
				readback.Status = "mismatch"
				result.Readback = readback
				return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back was invalid for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
			}
			matching = append(matching, canonical)
		}
	}
	var observed *dns.RecordSet
	if len(matching) == 1 {
		observed = &matching[0]
		observedHash, hashErr := dns.CanonicalRecordSetStateHash(mutation.zone.Name, mutation.recordName, mutation.recordType, observed)
		if hashErr != nil {
			readback.Status = "mismatch"
			result.Readback = readback
			return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back could not be hashed for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
		}
		readback.ObservedHash = observedHash
	} else if len(matching) == 0 {
		observedHash, hashErr := dns.CanonicalRecordSetStateHash(mutation.zone.Name, mutation.recordName, mutation.recordType, nil)
		if hashErr != nil {
			readback.Status = "mismatch"
			result.Readback = readback
			return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset absence could not be hashed for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
		}
		readback.ObservedHash = observedHash
	} else {
		observedHash, hashErr := dns.CanonicalRecordSetConflictHash(mutation.zone.Name, mutation.recordName, mutation.recordType, matching)
		if hashErr != nil {
			readback.Status = "mismatch"
			result.Readback = readback
			return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider duplicate RRset read-back could not be hashed for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
		}
		readback.ObservedHash = observedHash
	}
	if observedZone.Name != dns.CanonicalZoneName(mutation.zone.Name) || observedZone.Kind != mutation.zone.Kind {
		if len(matching) <= 1 {
			observedHash, hashErr := dns.CanonicalRecordSetMetadataMismatchHash(mutation.zone.Name, mutation.recordName, mutation.recordType, observedZone, observed)
			if hashErr != nil {
				readback.Status = "mismatch"
				result.Readback = readback
				return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset metadata mismatch could not be hashed for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
			}
			readback.ObservedHash = observedHash
		}
		readback.Status = "mismatch"
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back returned different zone metadata for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	exact := len(matching) <= 1
	if mutation.expected == nil {
		exact = exact && observed == nil
	} else {
		exact = exact && observed != nil && reflect.DeepEqual(*expected, *observed)
	}
	if !exact {
		readback.Status = "mismatch"
		result.Readback = readback
		return result, dns.MutationOutcomeUnknownError{Cause: fmt.Errorf("DNS provider RRset read-back did not match intended state for %s %s in %s", readback.RecordName, readback.RecordType, readback.ZoneName)}
	}
	readback.Status = "verified"
	result.Readback = readback
	return result, nil
}

func canonicalProviderRecordSet(recordSet *dns.RecordSet) (*dns.RecordSet, error) {
	if recordSet == nil {
		return nil, nil
	}
	canonical, err := dns.CanonicalizeReadbackRecordSet(*recordSet)
	if err != nil {
		return nil, err
	}
	return &canonical, nil
}

func (s *Server) rollbackWorkflowItem(ctx context.Context, cr models.ChangeRequest, item models.ChangeRequestItem, priorDesiredStates []store.DesiredStateMutation, opts dns.ApplyOptions) (dns.ApplyResult, store.DesiredStateMutation, error) {
	switch item.Operation {
	case models.ChangeOperationDeleteRecord:
		if item.Record == nil {
			return dns.ApplyResult{}, store.DesiredStateMutation{}, fmt.Errorf("rollback delete_record requires record payload")
		}
		zone, err := s.zoneForWorkflowItem(ctx, cr, item)
		if err != nil {
			return dns.ApplyResult{}, store.DesiredStateMutation{}, err
		}
		recordID := item.RecordID
		if recordID == "" {
			record, err := s.findRecordForRollback(ctx, zone.ID, item.Record)
			if err != nil {
				return dns.ApplyResult{}, store.DesiredStateMutation{}, err
			}
			recordID = record.ID
		}
		result, err := s.applyProviderRecordMutationWithProjection(ctx, zone.ID, recordID, nil, priorDesiredStates, opts)
		return result, store.DesiredStateMutation{
			Operation: models.ChangeOperationDeleteRecord,
			ZoneID:    zone.ID,
			RecordID:  recordID,
			Record: &store.RecordCreate{
				Name:   item.Record.Name,
				Type:   item.Record.Type,
				TTL:    item.Record.TTL,
				Value:  item.Record.Value,
				Status: item.Record.Status,
				Owner:  item.Record.Owner,
			},
		}, err
	case models.ChangeOperationUpsertRecord:
		if item.Record == nil {
			return dns.ApplyResult{}, store.DesiredStateMutation{}, fmt.Errorf("rollback upsert_record requires record payload")
		}
		zone, err := s.zoneForWorkflowItem(ctx, cr, item)
		if err != nil {
			return dns.ApplyResult{}, store.DesiredStateMutation{}, err
		}
		record := store.RecordCreate{
			Name:   item.Record.Name,
			Type:   item.Record.Type,
			TTL:    item.Record.TTL,
			Value:  item.Record.Value,
			Status: item.Record.Status,
			Owner:  item.Record.Owner,
		}
		if record.Status == "" {
			record.Status = models.RecordStatusActive
		}
		if record.TTL == 0 {
			record.TTL = zone.DefaultTTL
		}
		result, err := s.applyProviderRecordMutationWithProjection(ctx, zone.ID, item.RecordID, &record, priorDesiredStates, opts)
		return result, store.DesiredStateMutation{
			Operation: models.ChangeOperationUpsertRecord,
			ZoneID:    zone.ID,
			RecordID:  item.RecordID,
			Record:    &record,
		}, err
	default:
		return dns.ApplyResult{}, store.DesiredStateMutation{}, fmt.Errorf("rollback execution for %q is not supported in this slice", item.Operation)
	}
}

func (s *Server) zoneForWorkflowItem(ctx context.Context, cr models.ChangeRequest, item models.ChangeRequestItem) (models.Zone, error) {
	zoneID := item.ZoneID
	if zoneID == "" {
		zoneID = cr.ZoneID
	}
	if zoneID != "" {
		return s.store.GetZone(ctx, zoneID)
	}
	zoneName := strings.TrimSuffix(strings.ToLower(item.ZoneName), ".")
	if zoneName == "" {
		zoneName = strings.TrimSuffix(strings.ToLower(cr.ZoneName), ".")
	}
	for _, zone := range mustListZones(ctx, s.store) {
		if strings.TrimSuffix(strings.ToLower(zone.Name), ".") == zoneName {
			return zone, nil
		}
	}
	return models.Zone{}, store.ErrNotFound
}

func mustListZones(ctx context.Context, st store.Store) []models.Zone {
	zones, err := st.ListZones(ctx)
	if err != nil {
		return nil
	}
	return zones
}

func (s *Server) findRecordForRollback(ctx context.Context, zoneID string, payload *models.RecordChangePayload) (models.DNSRecord, error) {
	records, err := s.store.ListRecords(ctx, zoneID)
	if err != nil {
		return models.DNSRecord{}, err
	}
	for _, record := range records {
		if record.Status == models.RecordStatusDisabled {
			continue
		}
		if record.Name == payload.Name && record.Type == payload.Type && record.Value == payload.Value {
			return record, nil
		}
	}
	return models.DNSRecord{}, store.ErrNotFound
}

func zonePatchFromPayload(payload *models.ZoneChangePayload) *store.ZoneUpdate {
	if payload == nil {
		return &store.ZoneUpdate{}
	}
	patch := &store.ZoneUpdate{}
	if payload.Name != "" {
		name := dns.CanonicalZoneName(payload.Name)
		patch.Name = &name
	}
	if payload.Type != "" {
		kind := payload.Type
		patch.Type = &kind
	}
	if payload.Status != "" {
		status := payload.Status
		patch.Status = &status
	}
	if payload.DefaultTTL != 0 {
		ttl := payload.DefaultTTL
		patch.DefaultTTL = &ttl
	}
	if payload.Owner != "" {
		owner := payload.Owner
		patch.Owner = &owner
	}
	return patch
}

func (s *Server) providerZone(ctx context.Context, zoneID string) (dns.Zone, error) {
	zone, err := s.store.GetZone(ctx, zoneID)
	if err != nil {
		return dns.Zone{}, err
	}
	records, err := s.store.ListRecords(ctx, zoneID)
	if err != nil {
		return dns.Zone{}, err
	}
	recordSets, err := providerRecordSets(records)
	if err != nil {
		return dns.Zone{}, err
	}
	return dns.Zone{
		Name:       dns.CanonicalZoneName(zone.Name),
		Kind:       zone.Type,
		DefaultTTL: zone.DefaultTTL,
		Serial:     zone.Serial,
		Records:    recordSets,
	}, nil
}

func (s *Server) providerRecordSet(ctx context.Context, recordID string) (dns.Zone, dns.RecordSet, error) {
	record, err := s.store.GetRecord(ctx, recordID)
	if err != nil {
		return dns.Zone{}, dns.RecordSet{}, err
	}
	zone, err := s.store.GetZone(ctx, record.ZoneID)
	if err != nil {
		return dns.Zone{}, dns.RecordSet{}, err
	}
	records, err := s.store.ListRecords(ctx, record.ZoneID)
	if err != nil {
		return dns.Zone{}, dns.RecordSet{}, err
	}
	recordSets, err := providerRecordSets(records)
	if err != nil {
		return dns.Zone{}, dns.RecordSet{}, err
	}
	targetKey := dns.RecordSetKey(record.Name, record.Type)
	for _, recordSet := range recordSets {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) != targetKey {
			continue
		}
		return dns.Zone{
			Name:       dns.CanonicalZoneName(zone.Name),
			Kind:       zone.Type,
			DefaultTTL: zone.DefaultTTL,
			Serial:     zone.Serial,
		}, recordSet, nil
	}
	return dns.Zone{}, dns.RecordSet{}, store.ErrNotFound
}

func (s *Server) applyProviderRecordMutation(ctx context.Context, zoneID string, recordID string, desired *store.RecordCreate, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	return s.applyProviderRecordMutationWithProjection(ctx, zoneID, recordID, desired, nil, opts)
}

func (s *Server) applyProviderRecordMutationWithProjection(ctx context.Context, zoneID string, recordID string, desired *store.RecordCreate, priorDesiredStates []store.DesiredStateMutation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if !opts.DryRun && zoneID != "" {
		managed, err := s.store.IsZoneChangeSetManaged(ctx, zoneID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		if managed {
			return dns.ApplyResult{}, store.ErrZoneChangeSetManaged
		}
	}
	if zoneID == "" && recordID != "" {
		record, err := s.store.GetRecord(ctx, recordID)
		if err != nil {
			return dns.ApplyResult{}, err
		}
		zoneID = record.ZoneID
	}
	managerState, err := s.store.GetZoneDesiredState(ctx, zoneID)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	mutation, err := s.prepareProviderRecordMutation(ctx, zoneID, recordID, desired, priorDesiredStates)
	if err != nil {
		return dns.ApplyResult{}, err
	}
	mutation.managerStateHash = managerState.DesiredZoneHash
	return s.executeAndVerifyProviderRecordMutation(ctx, mutation, opts)
}

type providerRecordMutation struct {
	zoneID           string
	managerStateHash string
	zone             dns.Zone
	recordName       string
	recordType       models.RecordType
	expected         *dns.RecordSet
	clientCacheTTL   int
}

func (s *Server) prepareProviderRecordMutation(ctx context.Context, zoneID string, recordID string, desired *store.RecordCreate, priorDesiredStates []store.DesiredStateMutation) (providerRecordMutation, error) {
	zone, recordSet, err := s.providerRecordSetAfterMutation(ctx, zoneID, recordID, desired, priorDesiredStates)
	if err != nil {
		return providerRecordMutation{}, err
	}
	mutation := providerRecordMutation{zoneID: zoneID, zone: zone, expected: recordSet}
	if recordSet != nil {
		mutation.recordName = recordSet.Name
		mutation.recordType = recordSet.Type
		mutation.clientCacheTTL = zone.DefaultTTL
		return mutation, nil
	}
	if recordID == "" {
		return providerRecordMutation{}, fmt.Errorf("recordId is required to delete an RRset")
	}
	record, err := s.store.GetRecord(ctx, recordID)
	if err != nil {
		return providerRecordMutation{}, err
	}
	mutation.recordName = record.Name
	mutation.recordType = record.Type
	mutation.clientCacheTTL = record.TTL
	return mutation, nil
}

func (s *Server) executeProviderRecordMutation(ctx context.Context, mutation providerRecordMutation, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if mutation.expected == nil {
		return s.dnsProvider.DeleteRecordSet(ctx, mutation.zone.Name, mutation.recordName, mutation.recordType, opts)
	}
	return s.dnsProvider.UpsertRecordSet(ctx, mutation.zone.Name, *mutation.expected, opts)
}

func (s *Server) providerRecordSetAfterMutation(ctx context.Context, zoneID string, recordID string, desired *store.RecordCreate, priorDesiredStates []store.DesiredStateMutation) (dns.Zone, *dns.RecordSet, error) {
	var existing models.DNSRecord
	if recordID != "" {
		var err error
		existing, err = s.store.GetRecord(ctx, recordID)
		if err != nil {
			return dns.Zone{}, nil, err
		}
		if zoneID == "" {
			zoneID = existing.ZoneID
		}
		if existing.ZoneID != zoneID {
			return dns.Zone{}, nil, store.ErrConflict
		}
	}
	if zoneID == "" {
		return dns.Zone{}, nil, fmt.Errorf("zoneId is required")
	}
	if desired == nil && recordID == "" {
		return dns.Zone{}, nil, fmt.Errorf("recordId or desired record is required")
	}

	zone, err := s.store.GetZone(ctx, zoneID)
	if err != nil {
		return dns.Zone{}, nil, err
	}
	providerZone := dns.Zone{
		Name:       dns.CanonicalZoneName(zone.Name),
		Kind:       zone.Type,
		DefaultTTL: zone.DefaultTTL,
		Serial:     zone.Serial,
	}

	targetName := existing.Name
	targetType := existing.Type
	if desired != nil {
		targetName = desired.Name
		targetType = desired.Type
		if recordID != "" && dns.RecordSetKey(existing.Name, existing.Type) != dns.RecordSetKey(targetName, targetType) {
			return dns.Zone{}, nil, fmt.Errorf("%w: changing a record name or type requires a zone change set", dns.ErrNotImplemented)
		}
	}
	targetKey := dns.RecordSetKey(targetName, targetType)
	records, err := s.store.ListRecords(ctx, zoneID)
	if err != nil {
		return dns.Zone{}, nil, err
	}
	records = projectDesiredRecordMutations(records, priorDesiredStates)
	targetRecords := make([]models.DNSRecord, 0, len(records)+1)
	for _, record := range records {
		if record.ZoneID != zoneID || record.ID == recordID || dns.RecordSetKey(record.Name, record.Type) != targetKey {
			continue
		}
		if desired != nil {
			record.TTL = desired.TTL
		}
		targetRecords = append(targetRecords, record)
	}
	if desired != nil && desired.Status != models.RecordStatusDisabled {
		targetRecords = append(targetRecords, models.DNSRecord{
			ZoneID: zoneID,
			Name:   desired.Name,
			Type:   desired.Type,
			TTL:    desired.TTL,
			Value:  desired.Value,
			Status: desired.Status,
		})
	}
	recordSets, err := providerRecordSets(targetRecords)
	if err != nil {
		return dns.Zone{}, nil, err
	}
	if len(recordSets) == 0 {
		return providerZone, nil, nil
	}
	recordSet := recordSets[0]
	return providerZone, &recordSet, nil
}

func projectDesiredRecordMutations(records []models.DNSRecord, mutations []store.DesiredStateMutation) []models.DNSRecord {
	projected := append([]models.DNSRecord(nil), records...)
	for index, mutation := range mutations {
		switch mutation.Operation {
		case models.ChangeOperationUpsertRecord:
			if mutation.Record == nil {
				continue
			}
			updated := false
			if mutation.RecordID != "" {
				for recordIndex := range projected {
					if projected[recordIndex].ID != mutation.RecordID {
						continue
					}
					if mutation.Record.Name != "" {
						projected[recordIndex].Name = mutation.Record.Name
					}
					if mutation.Record.Type != "" {
						projected[recordIndex].Type = mutation.Record.Type
					}
					if mutation.Record.TTL != 0 {
						projected[recordIndex].TTL = mutation.Record.TTL
					}
					if mutation.Record.Value != "" {
						projected[recordIndex].Value = mutation.Record.Value
					}
					if mutation.Record.Status != "" {
						projected[recordIndex].Status = mutation.Record.Status
					}
					if mutation.Record.Owner != "" {
						projected[recordIndex].Owner = mutation.Record.Owner
					}
					updated = true
					break
				}
			}
			if updated {
				continue
			}
			projected = append(projected, models.DNSRecord{
				ID:     fmt.Sprintf("projected-record-%d", index),
				ZoneID: mutation.ZoneID,
				Name:   mutation.Record.Name,
				Type:   mutation.Record.Type,
				TTL:    mutation.Record.TTL,
				Value:  mutation.Record.Value,
				Status: mutation.Record.Status,
				Owner:  mutation.Record.Owner,
			})
		case models.ChangeOperationDeleteRecord:
			for recordIndex := range projected {
				if projected[recordIndex].ID == mutation.RecordID {
					projected[recordIndex].Status = models.RecordStatusDisabled
				}
			}
		}
	}

	active := make([]models.DNSRecord, 0, len(projected))
	for _, record := range projected {
		if record.Status != models.RecordStatusDisabled {
			active = append(active, record)
		}
	}
	return active
}

func providerRecordSets(records []models.DNSRecord) ([]dns.RecordSet, error) {
	type aggregate struct {
		recordSet dns.RecordSet
		values    map[string]struct{}
	}

	byKey := make(map[string]*aggregate, len(records))
	for _, record := range records {
		if record.Status == models.RecordStatusDisabled {
			continue
		}
		key := dns.RecordSetKey(record.Name, record.Type)
		group, ok := byKey[key]
		if !ok {
			group = &aggregate{
				recordSet: dns.RecordSet{
					Name: record.Name,
					Type: record.Type,
					TTL:  record.TTL,
				},
				values: map[string]struct{}{},
			}
			byKey[key] = group
		} else if group.recordSet.TTL != record.TTL {
			return nil, fmt.Errorf("record set %s has inconsistent TTLs", key)
		}
		group.values[record.Value] = struct{}{}
	}

	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	recordSets := make([]dns.RecordSet, 0, len(keys))
	for _, key := range keys {
		group := byKey[key]
		group.recordSet.Values = make([]string, 0, len(group.values))
		for value := range group.values {
			group.recordSet.Values = append(group.recordSet.Values, value)
		}
		sort.Strings(group.recordSet.Values)
		recordSets = append(recordSets, dns.CloneRecordSet(group.recordSet))
	}
	return recordSets, nil
}

func (s *Server) writeDNSError(w http.ResponseWriter, r *http.Request, err error, code string, message string) {
	if dns.IsMutationOutcomeUnknown(err) {
		s.logger.Error(message, "error", safeAuditMessage(err.Error()))
		writeError(w, r, http.StatusBadGateway, "DNS_APPLY_OUTCOME_UNKNOWN", "DNS provider outcome is unknown; reconciliation is required before another change")
		return
	}
	if errors.Is(err, dns.ErrNotImplemented) {
		writeError(w, r, http.StatusNotImplemented, "DNS_PROVIDER_NOT_IMPLEMENTED", err.Error())
		return
	}
	if errors.Is(err, dns.ErrCatalogZoneMutation) {
		writeError(w, r, http.StatusConflict, "DNS_CATALOG_ZONE_DISABLED", "catalog-managed zones are disabled for V1 mutation")
		return
	}
	if errors.Is(err, dns.ErrMultiRRSetAtomicityUnproven) {
		writeError(w, r, http.StatusConflict, "DNS_MULTIRRSET_ATOMICITY_UNPROVEN", "multi-RRset serving atomicity is unproven for the configured PowerDNS profile")
		return
	}
	if errors.Is(err, dns.ErrProviderZoneNotPublished) {
		writeError(w, r, http.StatusConflict, "DNS_ZONE_NOT_PUBLISHED", "publish the zone to the DNS engine before publishing records")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "requested object was not found")
		return
	}
	var powerDNSError dns.PowerDNSError
	if errors.As(err, &powerDNSError) && powerDNSError.StatusCode == http.StatusNotFound {
		writeError(w, r, http.StatusNotFound, "DNS_PROVIDER_ZONE_NOT_FOUND", "zone is not published in the DNS provider")
		return
	}
	if errors.Is(err, store.ErrZoneChangeSetManaged) {
		writeError(w, r, http.StatusConflict, "ZONE_CHANGE_SET_REQUIRED", "zone is managed by the change-set concurrency path and rejects legacy provider mutation")
		return
	}
	if errors.Is(err, store.ErrAgentZoneDeliveryRequired) {
		writeError(w, r, http.StatusConflict, "DIRECT_DNS_APPLY_AGENT_REQUIRED", "steady-state DNS publication requires the fenced Agent delivery path")
		return
	}
	if errors.Is(err, store.ErrZoneProviderMutationUnresolved) {
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_UNRESOLVED", "zone has an unresolved provider mutation; reconciliation is required before another change")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, r, http.StatusConflict, "DNS_MUTATION_CONFLICT", "DNS mutation conflicts with retained state or idempotency evidence")
		return
	}
	s.logger.Error(message, "error", safeAuditMessage(err.Error()))
	writeError(w, r, http.StatusInternalServerError, code, message)
}

func validateZoneCreate(w http.ResponseWriter, r *http.Request, payload models.ZoneCreateRequest) (store.ZoneCreate, bool) {
	zoneName, warnings, ok := validateZoneNameForAPI(w, r, payload.Name, "name")
	if !ok {
		return store.ZoneCreate{}, false
	}

	kind := payload.Type
	if kind == "" {
		kind = payload.Kind
	}
	if kind == "" {
		kind = models.ZoneTypePrimary
	}
	if !validZoneType(kind) {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_KIND_INVALID", "zone type is invalid", "type")
		return store.ZoneCreate{}, false
	}

	ttl := payload.DefaultTTL
	if ttl == 0 {
		ttl = 300
	}
	if err := validation.ValidateTTL(ttl); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "TTL_INVALID", err.Error(), "defaultTtl")
		return store.ZoneCreate{}, false
	}

	return store.ZoneCreate{
		Name:          zoneName,
		Type:          kind,
		Status:        models.ZoneStatusActive,
		DefaultTTL:    ttl,
		Owner:         strings.TrimSpace(payload.Owner),
		SOAMName:      strings.TrimSpace(payload.SOAMName),
		SOARName:      strings.TrimSpace(payload.SOARName),
		SOASerial:     payload.SOASerial,
		SOARefresh:    payload.SOARefresh,
		SOARetry:      payload.SOARetry,
		SOAExpire:     payload.SOAExpire,
		SOAMinimum:    payload.SOAMinimum,
		DNSSECEnabled: payload.DNSSECEnabled,
		Warnings:      warnings,
	}, true
}

func validateZoneUpdate(w http.ResponseWriter, r *http.Request, payload models.ZonePatchRequest) (store.ZoneUpdate, bool) {
	var input store.ZoneUpdate
	if payload.Name != nil {
		zoneName, warnings, ok := validateZoneNameForAPI(w, r, *payload.Name, "name")
		if !ok {
			return store.ZoneUpdate{}, false
		}
		input.Name = &zoneName
		input.Warnings = warnings
	}
	kind := payload.Type
	if kind == nil {
		kind = payload.Kind
	}
	if kind != nil {
		if !validZoneType(*kind) {
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_KIND_INVALID", "zone type is invalid", "type")
			return store.ZoneUpdate{}, false
		}
		input.Type = kind
	}
	if payload.Status != nil {
		if !validZoneStatus(*payload.Status) {
			writeFieldError(w, r, http.StatusBadRequest, "ZONE_STATUS_INVALID", "zone status is invalid", "status")
			return store.ZoneUpdate{}, false
		}
		input.Status = payload.Status
	}
	if payload.DefaultTTL != nil {
		if err := validation.ValidateTTL(*payload.DefaultTTL); err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "TTL_INVALID", err.Error(), "defaultTtl")
			return store.ZoneUpdate{}, false
		}
		input.DefaultTTL = payload.DefaultTTL
	}
	if payload.Owner != nil {
		owner := strings.TrimSpace(*payload.Owner)
		input.Owner = &owner
	}
	return input, true
}

func validateRecordCreate(w http.ResponseWriter, r *http.Request, zone models.Zone, payload models.RecordCreateRequest) (store.RecordCreate, bool) {
	name, ok := validateRecordNameForAPI(w, r, payload.Name, zone.Name)
	if !ok {
		return store.RecordCreate{}, false
	}
	recordType := models.RecordType(strings.ToUpper(strings.TrimSpace(string(payload.Type))))
	if !validRecordType(recordType) {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_TYPE_INVALID", "record type is invalid", "type")
		return store.RecordCreate{}, false
	}
	ttl := payload.TTL
	if ttl == 0 {
		ttl = zone.DefaultTTL
	}
	if ttl == 0 {
		ttl = 300
	}
	if err := validation.ValidateTTL(ttl); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "TTL_INVALID", err.Error(), "ttl")
		return store.RecordCreate{}, false
	}
	value := strings.TrimSpace(payload.Value)
	if err := validation.ValidateRecordValue(recordType, value); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_VALUE_INVALID", err.Error(), "value")
		return store.RecordCreate{}, false
	}
	status := payload.Status
	if status == "" {
		status = models.RecordStatusActive
	}
	if !validRecordStatus(status) {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_STATUS_INVALID", "record status is invalid", "status")
		return store.RecordCreate{}, false
	}
	owner := strings.TrimSpace(payload.Owner)
	if !validateRecordOwnerForAPI(w, r, owner, "owner") {
		return store.RecordCreate{}, false
	}
	return store.RecordCreate{
		Name:   name,
		Type:   recordType,
		TTL:    ttl,
		Value:  value,
		Status: status,
		Owner:  owner,
	}, true
}

func validateRecordUpdate(w http.ResponseWriter, r *http.Request, zone models.Zone, existing models.DNSRecord, payload models.RecordPatchRequest) (store.RecordUpdate, bool) {
	var input store.RecordUpdate
	finalName := existing.Name
	if payload.Name != nil {
		name, ok := validateRecordNameForAPI(w, r, *payload.Name, zone.Name)
		if !ok {
			return store.RecordUpdate{}, false
		}
		finalName = name
		input.Name = &name
	}
	finalType := existing.Type
	if payload.Type != nil {
		recordType := models.RecordType(strings.ToUpper(strings.TrimSpace(string(*payload.Type))))
		if !validRecordType(recordType) {
			writeFieldError(w, r, http.StatusBadRequest, "RECORD_TYPE_INVALID", "record type is invalid", "type")
			return store.RecordUpdate{}, false
		}
		finalType = recordType
		input.Type = &recordType
	}
	if payload.TTL != nil {
		if err := validation.ValidateTTL(*payload.TTL); err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "TTL_INVALID", err.Error(), "ttl")
			return store.RecordUpdate{}, false
		}
		input.TTL = payload.TTL
	}
	finalValue := existing.Value
	if payload.Value != nil {
		value := strings.TrimSpace(*payload.Value)
		if value == "" {
			writeFieldError(w, r, http.StatusBadRequest, "RECORD_VALUE_INVALID", "record value is required", "value")
			return store.RecordUpdate{}, false
		}
		finalValue = value
		input.Value = &value
	}
	if err := validation.ValidateRecordValue(finalType, finalValue); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_VALUE_INVALID", err.Error(), "value")
		return store.RecordUpdate{}, false
	}
	if finalName == "" {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_NAME_INVALID", "record name is required", "name")
		return store.RecordUpdate{}, false
	}
	if payload.Status != nil {
		if !validRecordStatus(*payload.Status) {
			writeFieldError(w, r, http.StatusBadRequest, "RECORD_STATUS_INVALID", "record status is invalid", "status")
			return store.RecordUpdate{}, false
		}
		input.Status = payload.Status
	}
	if payload.Owner != nil {
		owner := strings.TrimSpace(*payload.Owner)
		if !validateRecordOwnerForAPI(w, r, owner, "owner") {
			return store.RecordUpdate{}, false
		}
		input.Owner = &owner
	}
	return input, true
}

func validateChangeRequestItems(w http.ResponseWriter, r *http.Request, items []models.ChangeRequestItem) bool {
	for index, item := range items {
		if item.Record == nil {
			continue
		}
		owner := strings.TrimSpace(item.Record.Owner)
		if owner == "" {
			continue
		}
		field := fmt.Sprintf("items[%d].record.owner", index)
		if !validateRecordOwnerForAPI(w, r, owner, field) {
			return false
		}
	}
	return true
}

func validateRecordOwnerForAPI(w http.ResponseWriter, r *http.Request, owner string, field string) bool {
	if owner == acmeDNS01Owner {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_OWNER_RESERVED", "ACME DNS-01 automation owner is reserved for the dedicated ACME DNS-01 API", field)
		return false
	}
	return true
}

func validateZoneNameForAPI(w http.ResponseWriter, r *http.Request, name string, field string) (string, []string, bool) {
	result, err := validation.NormalizeZoneName(name)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ZONE_NAME_INVALID", err.Error(), field)
		return "", nil, false
	}
	warnings := make([]string, 0, len(result.Warnings))
	for _, warning := range result.Warnings {
		warnings = append(warnings, warning.Message)
	}
	return result.Name, warnings, true
}

func validateRecordNameForAPI(w http.ResponseWriter, r *http.Request, name string, zoneName string) (string, bool) {
	normalized, err := validation.NormalizeRecordName(name, zoneName)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "RECORD_NAME_INVALID", err.Error(), "name")
		return "", false
	}
	return normalized, true
}

func (s *Server) writeStoreError(w http.ResponseWriter, r *http.Request, err error, code string, message string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "requested object was not found")
	case errors.Is(err, store.ErrDuplicate):
		writeError(w, r, http.StatusConflict, "DUPLICATE", "object already exists")
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, "DNS_RECORD_CONFLICT", "record conflicts with existing DNS data")
	case errors.Is(err, store.ErrZoneChangeSetManaged):
		writeError(w, r, http.StatusConflict, "ZONE_CHANGE_SET_REQUIRED", "zone is managed by the change-set concurrency path and rejects legacy mutation")
	case errors.Is(err, store.ErrZoneProviderMutationUnresolved):
		writeError(w, r, http.StatusConflict, "ZONE_PROVIDER_MUTATION_UNRESOLVED", "zone has an unresolved provider mutation; reconciliation is required before another change")
	case errors.Is(err, store.ErrZoneDesiredStateDrift):
		writeError(w, r, http.StatusConflict, "ZONE_DESIRED_STATE_DRIFT", "stored zone projection does not match the persisted desired state; operator reconciliation is required")
	default:
		s.logger.Error(message, "error", safeAuditMessage(err.Error()))
		writeError(w, r, http.StatusInternalServerError, code, message)
	}
}

func (s *Server) writeWorkflowDecisionStoreError(w http.ResponseWriter, r *http.Request, err error, code string, message string) {
	if errors.Is(err, store.ErrConflict) {
		writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_DECISION_CONFLICT", "decision conflicts with the current change request state or reuses an idempotency key")
		return
	}
	s.writeStoreError(w, r, err, code, message)
}

func (s *Server) writeWorkflowScheduleStoreError(w http.ResponseWriter, r *http.Request, err error, operation string, code string, message string) {
	if errors.Is(err, store.ErrConflict) {
		requiredState := "Approved"
		if operation == "unschedule" {
			requiredState = "Scheduled"
		}
		writeError(w, r, http.StatusConflict, "INVALID_CHANGE_REQUEST_STATE", "change request must be "+requiredState+" to "+operation)
		return
	}
	s.writeStoreError(w, r, err, code, message)
}

func (s *Server) writeWorkflowExecutionStartStoreError(w http.ResponseWriter, r *http.Request, err error, code string, message string) {
	if errors.Is(err, store.ErrDuplicate) {
		writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a workflow execution")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_EXECUTION_CONFLICT", "change request execution eligibility changed before execution could start")
		return
	}
	s.writeStoreError(w, r, err, code, message)
}

func (s *Server) writeWorkflowRollbackStartStoreError(w http.ResponseWriter, r *http.Request, err error, code string, message string) {
	if errors.Is(err, store.ErrDuplicate) {
		writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_ROLLBACK_IDEMPOTENCY_CONFLICT", "Idempotency-Key was already used for a workflow rollback")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, r, http.StatusConflict, "CHANGE_REQUEST_ROLLBACK_CONFLICT", "change request rollback eligibility changed before rollback could start")
		return
	}
	s.writeStoreError(w, r, err, code, message)
}

func (s *Server) auditEvent(r *http.Request, idempotencyKey string, action string, objectType string, objectID string) audit.Event {
	actor, ok := auth.ActorFromContext(r.Context())
	if !ok {
		actor = auth.SystemActor()
	}
	return s.auditEventForActor(r, actor, idempotencyKey, action, objectType, objectID)
}

func (s *Server) auditEventForActor(r *http.Request, actor auth.Actor, idempotencyKey string, action string, objectType string, objectID string) audit.Event {
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        "manager_api.mutation",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           action,
		ObjectType:       objectType,
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           "success",
	}
}

func (s *Server) dnsAuditEventForActor(r *http.Request, actor auth.Actor, correlationID string, idempotencyKey string, action string, objectID string, value any, result string, errorCode string, errorMessage string) audit.Event {
	event := audit.Event{
		CorrelationID:    correlationID,
		EventType:        "dns_engine.action",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           action,
		ObjectType:       "dns_engine",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		AfterValue:       value,
		Result:           result,
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
	if event.Result == "" {
		event.Result = "success"
	}
	return event
}

func (s *Server) workflowAuditEvent(r *http.Request, actor auth.Actor, idempotencyKey string, action string, objectID string, result string, errorCode string, errorMessage string) audit.Event {
	if result == "" {
		result = "success"
	}
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        "change_workflow.action",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           action,
		ObjectType:       "change_request",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           result,
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
}

func (s *Server) auditDenied(r *http.Request, actor auth.Actor, action string, objectType string, objectID string, errorCode string, errorMessage string) {
	_, _ = s.store.AppendAudit(r.Context(), audit.Event{
		CorrelationID:    requestID(r),
		EventType:        "manager_api.auth",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           action,
		ObjectType:       objectType,
		ObjectID:         objectID,
		Result:           "denied",
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	})
}

func actorUserID(actor auth.Actor) string {
	if actor.Type == auth.ActorTypeUser {
		return actor.ID
	}
	return ""
}

func safeAuditMessage(message string) string {
	message = redactSensitiveMessage(message)
	if len(message) > 256 {
		return message[:256]
	}
	return message
}

var (
	sensitiveSingleQuotedTokenLikePattern = regexp.MustCompile(`'[A-Za-z0-9_-]{20,}'`)
	sensitiveDoubleQuotedTokenLikePattern = regexp.MustCompile(`"[A-Za-z0-9_-]{20,}"`)
	authorizationBearerPattern            = regexp.MustCompile(`(?i)authorization\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/=-]+`)
	bearerTokenPattern                    = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	acmeDNS01DigestPattern                = regexp.MustCompile(`(^|[^A-Za-z0-9_-])([A-Za-z0-9_-]{43})([^A-Za-z0-9_-]|$)`)
)

func redactSensitiveMessage(message string) string {
	message = sensitiveSingleQuotedTokenLikePattern.ReplaceAllString(message, `'<redacted>'`)
	message = sensitiveDoubleQuotedTokenLikePattern.ReplaceAllString(message, `"<redacted>"`)
	message = authorizationBearerPattern.ReplaceAllString(message, "Authorization: <redacted>")
	message = bearerTokenPattern.ReplaceAllString(message, "Bearer <redacted>")
	message = acmeDNS01DigestPattern.ReplaceAllString(message, `${1}<redacted>${3}`)
	return message
}

func rejectDuplicateJSONRequestFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicateJSONRequestValue(decoder)
}

func rejectDuplicateJSONRequestValue(decoder *json.Decoder) error {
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
				return errors.New("request object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("request object contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateJSONRequestValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("request object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateJSONRequestValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("request array is invalid")
		}
	default:
		return errors.New("request JSON is invalid")
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	return true
}

// decodeRequiredJSON accepts exactly one bounded, non-null JSON value.
// Endpoint-specific target unmarshalling may impose stricter structural rules.
func decodeRequiredJSON(w http.ResponseWriter, r *http.Request, target any, maxBytes int64) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_BODY_TOO_LARGE", "request body exceeds the maximum size")
			return false
		}
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	if err := rejectDuplicateJSONRequestFields(body); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	return true
}

// decodeOptionalJSON accepts a zero-byte body while enforcing one bounded,
// non-null JSON value when any bytes are supplied. It is intentionally
// endpoint-specific so mandatory-body mutations keep decodeJSON's behavior.
func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	return decodeOptionalJSONWithLimit(w, r, target, maxChangeRequestDecisionBodyBytes)
}

func decodeOptionalJSONWithLimit(w http.ResponseWriter, r *http.Request, target any, maxBytes int64) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_BODY_TOO_LARGE", "request body exceeds the maximum size")
			return false
		}
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	if len(body) == 0 {
		return true
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	if err := rejectDuplicateJSONRequestFields(body); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "request body must be valid JSON")
		return false
	}
	return true
}

func requireNoRequestBody(w http.ResponseWriter, r *http.Request) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 0))
	if err != nil || len(body) != 0 {
		writeError(w, r, http.StatusBadRequest, "REQUEST_BODY_NOT_ALLOWED", "request body is not allowed for this operation")
		return false
	}
	return true
}

func strictOptionalBooleanQuery(w http.ResponseWriter, r *http.Request, name string) (bool, bool) {
	query, ok := strictQueryValues(w, r, name)
	if !ok {
		return false, false
	}
	values, present := query[name]
	if !present {
		return false, true
	}
	if len(values) != 1 || (values[0] != "true" && values[0] != "false") {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", name+" must be supplied at most once as exactly true or false", name)
		return false, false
	}
	return values[0] == "true", true
}

func strictQueryValues(w http.ResponseWriter, r *http.Request, field string) (url.Values, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", field)
		return nil, false
	}
	return query, true
}

func strictOptionalStringQuery(query url.Values, w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	values, present := query[name]
	if !present {
		return "", true
	}
	if len(values) != 1 {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", name+" must be supplied at most once", name)
		return "", false
	}
	return values[0], true
}

func requireIdempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) != 1 {
		writeFieldError(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "mutation requests require an Idempotency-Key header containing 8 to 512 characters without surrounding whitespace or control characters", "Idempotency-Key")
		return "", false
	}
	value := values[0]
	length := utf8.RuneCountInString(value)
	valid := utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && value == strings.TrimSpace(value) && length >= 8 && length <= 512
	if valid {
		for _, character := range value {
			if unicode.IsControl(character) {
				valid = false
				break
			}
		}
	}
	if !valid {
		writeFieldError(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "mutation requests require an Idempotency-Key header containing 8 to 512 characters without surrounding whitespace or control characters", "Idempotency-Key")
		return "", false
	}
	return value, true
}

func validZoneType(value models.ZoneType) bool {
	switch value {
	case models.ZoneTypePrimary, models.ZoneTypeSecondary, models.ZoneTypeReverse, models.ZoneTypeStub:
		return true
	default:
		return false
	}
}

func validZoneStatus(value models.ZoneStatus) bool {
	switch value {
	case models.ZoneStatusActive, models.ZoneStatusPaused, models.ZoneStatusDisabled, models.ZoneStatusLocked, models.ZoneStatusPendingDelete:
		return true
	default:
		return false
	}
}

func validRecordType(value models.RecordType) bool {
	switch value {
	case models.RecordTypeA, models.RecordTypeAAAA, models.RecordTypeCNAME, models.RecordTypeTXT, models.RecordTypeMX, models.RecordTypeSRV, models.RecordTypePTR, models.RecordTypeCAA, models.RecordTypeNS, models.RecordTypeSOA:
		return true
	default:
		return false
	}
}

func validRecordStatus(value models.RecordStatus) bool {
	switch value {
	case models.RecordStatusActive, models.RecordStatusPending, models.RecordStatusDisabled:
		return true
	default:
		return false
	}
}
