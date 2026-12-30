# Alerts

Alert rule assets live in `deploy/observability/prometheus/alerts.yml`.

Important alert names:

- ManagerDown
- ManagerDBNotReady
- DNSProviderUnhealthy
- NodeHeartbeatStale
- NodeCertExpiringSoon
- CertExpiryCritical
- DesiredStateSignatureFailures
- AgentApplyFailures
- WorkflowExecutionFailures
- WorkflowRollbackFailures
- BackupStale
- BackupFailures
- RestoreAttemptFailed
- RestoreReplaySafetyBlocked
- RestoreVerificationFailed
- AgentDeliveryDeadLetter
- AgentDeliveryOutboxStale
- StaleWriterAttempts
- ObserverEvidenceStale
- ObservedStateTargetFailures
- ObservedStateDrift
- AuditWriteFailures
- HighRBACDenials
- HighAuthFailures

The Manager also exposes active local alert evaluation at `GET /api/v1/ops/alerts/active`.

Slice 14 adds HA topology alerts:

- TopologyValidationFailed
- ZoneReplicationLagging
- AuthoritativeSecondaryDown
- ResolverPoolDegraded
- EdgePoolDegraded
- SiteDNSDegraded
- TSIGKeyExpiringOrRotationDue
- FailoverEventRecorded

Slice 15 adds transfer-specific alerts:

- ZoneReplicationFailed
- ZoneSerialMismatch
- OpenAXFRDetected
- TSIGRotationDue
- TSIGTransferFailed

Slice 16 adds HA security and replication SLO alerts:

- ZoneReplicationCriticalLag
- ZoneReplicationSLOBreach
- TSIGSecretUnencrypted
- TSIGCustodyMisconfigured
- IXFRNotProven
- TSIGRotationOverdue
- HAUpgradePrecheckFailed

Slice 17 adds production deployment alerts:

- DeploymentValidationFailed
- DeploymentAcceptanceFailed
- ProductionTopologyApplyBlocked
- DeploymentPlanStale
- HARunbookCheckFailed

Slice 20 adds DNSSEC alerts:

- DNSSECValidationFailed
- DNSSECTrustAnchorMissing
- DNSSECKeyRolloverDue

Slice 21 adds secure DNS transport alerts:

- SecureDNSProbeFailures
- SecureDNSCertificateExpiringSoon

These alerts are based on Manager topology snapshots and lab/operator-reported state. A sample Alertmanager policy is now provided at `deploy/observability/alertmanager/alertmanager.yml` with severity-based local receiver routing. Production traffic-steering and channel policy integration remain open.
