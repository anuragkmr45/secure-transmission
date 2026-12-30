import assert from "node:assert/strict";
import test from "node:test";

import {
  ACCESS_RULE_TEMPLATES,
  RESOURCE_CONFIG,
  accessRuleTemplateValues,
  approvalReviewReadiness,
  artifactVerificationReadiness,
  attachApprovalIdentityNames,
  attachAuditIdentityNames,
  attachConnectionApplicationNames,
  auditActorContext,
  auditActorLabel,
  auditOutcome,
  applicationFormValues,
  applicationPolicyDraftValues,
  applicationProtectionStatus,
  buildReviewedChangeDraft,
  deviceSafetyAssessment,
  connectionApplicationLabel,
  friendlyAuditAction,
  isArtifactEligibleApplication,
  reviewedChangeOptions,
  secureConnectionGroups,
  validateFormFields,
} from "../js/resources.js";

import {
  displayText,
  includesSearch,
  isFqdn,
  isIpAddress,
  isIpv4,
  normalizeSession,
  parseRoute,
  splitList,
  statusTone,
} from "../js/utils.js";

test("plain-language access rule templates keep reviewed safety defaults", () => {
  assert.deepEqual(Object.keys(ACCESS_RULE_TEMPLATES), [
    "standard",
    "team",
    "named_people",
    "contractor",
    "block_people",
    "block_team",
    "block_computers",
  ]);
  const contractor = accessRuleTemplateValues("contractor", { application_id: "app-id" });
  assert.equal(contractor.application_id, "app-id");
  assert.equal(contractor.effect, "allow");
  assert.equal(contractor.principal_mode, "SELECTED_IDENTITIES");
  assert.equal(contractor.session_ttl_seconds, "900");
  assert.equal(contractor.require_mfa, true);
  assert.equal(contractor.allowed_source_zones, "");
  assert.equal(accessRuleTemplateValues("standard").allowed_device_groups, "");
  assert.equal(accessRuleTemplateValues("block_people").principal_mode, "SELECTED_IDENTITIES");
  assert.equal(accessRuleTemplateValues("block_team").principal_mode, "SELECTED_GROUPS");
  assert.equal(accessRuleTemplateValues("block_computers").principal_mode, "ANY_AUTHENTICATED_ON_DEVICE");
  assert.equal(accessRuleTemplateValues("unknown").rule_template, "standard");
  assert.equal(accessRuleTemplateValues("__proto__").rule_template, "standard");
});

test("activity history presents common audit actions in plain language", () => {
  assert.equal(friendlyAuditAction("auth.login"), "Signed in");
  assert.equal(friendlyAuditAction("tunnel.session.terminate_by_admin"), "Administrator ended connection");
  assert.equal(friendlyAuditAction("device.security_revoke"), "Permanently revoked computer certificate");
  assert.equal(friendlyAuditAction("device_posture.check_in"), "Checked computer fingerprint and safety controls");
  assert.equal(friendlyAuditAction("device_posture.finding_acknowledge"), "Acknowledged computer safety finding");
  assert.equal(friendlyAuditAction("custom.integration.event"), "Custom integration event");
  assert.equal(friendlyAuditAction(""), "Activity recorded");

  const actionColumn = RESOURCE_CONFIG.audit.columns.find((column) => column.label === "Action");
  assert.equal(actionColumn.value({ action: "policy.update" }), "Changed access rule");
  assert.equal(actionColumn.secondary({ action: "policy.update" }), "policy.update");
});

test("activity history keeps nested named actors and safe failure reasons visible", () => {
  const event = {
    actor: { type: "identity", display_name: "Security Admin", id: "identity-1" },
    source_ip: "10.70.0.12",
    result: "denied",
    details: { reason_code: "device_not_compliant", error_message: "Fresh posture evidence is required" },
  };
  assert.equal(auditActorLabel(event), "Security Admin");
  assert.equal(auditActorContext(event), "Named identity - source 10.70.0.12");
  assert.deepEqual(auditOutcome(event), {
    label: "Blocked",
    tone: "danger",
    detail: "Device not compliant: Fresh posture evidence is required",
  });
  assert.equal(auditActorLabel({ actor_type: "identity", actor_id: "admin-record-id" }), "admin-record-id");
  assert.equal(RESOURCE_CONFIG.audit.columns.find((column) => column.label === "Actor").value(event), "Security Admin");
  assert.equal(RESOURCE_CONFIG.audit.columns.find((column) => column.label === "Result").value(event).label, "Blocked");

  const enriched = attachAuditIdentityNames({ items: [{ actor_type: "identity", actor_id: "identity-1" }] }, [
    { id: "identity-1", display_name: "Security Admin", username: "sec.admin" },
  ]);
  assert.equal(auditActorLabel(enriched.items[0]), "Security Admin (sec.admin)");

  const approvals = attachApprovalIdentityNames({ items: [{ requested_by: "identity-1", approved_by: null }] }, [
    { id: "identity-1", display_name: "Security Admin", username: "sec.admin" },
  ]);
  assert.equal(approvals.items[0].requested_by_display_name, "Security Admin (sec.admin)");
});

test("secure connections show a friendly bound application and safely fall back to a short ID", () => {
  const applicationId = "33333333-3333-4333-8333-333333333333";
  const collection = attachConnectionApplicationNames({
    items: [
      { id: "session-1", application_id: applicationId },
      { id: "session-2", application_id: "44444444-4444-4444-8444-444444444444" },
    ],
    total: 2,
    page: 1,
    page_size: 25,
  }, [{ id: applicationId, name: "Finance ERP", fqdn: "erp.securetransmission.local" }]);
  assert.equal(connectionApplicationLabel(collection.items[0]), "Finance ERP - erp.securetransmission.local");
  assert.equal(connectionApplicationLabel(collection.items[1]), "Application 44444444...4444");
  assert.equal(connectionApplicationLabel({}), "Application not reported");
  assert.equal(RESOURCE_CONFIG.connections.columns[0].label, "Application");
  assert.equal(RESOURCE_CONFIG.connections.columns[0].value(collection.items[0]), "Finance ERP - erp.securetransmission.local");
});

test("secure connections group active application sessions under each gateway without overstating PQC", () => {
  const groups = secureConnectionGroups({
    items: [
      { status: "active", gateway_id: "gateway-a", application_name: "ERP", transport: { pqc: { profile: "classical" } } },
      { status: "active", gateway_id: "gateway-a", application_name: "ERP", transport: { pqc: { profile: "hybrid-pqc" } } },
      { status: "active", gateway_id: "gateway-b", application_name: "HR" },
      { status: "terminated", gateway_id: "gateway-a", application_name: "ERP", transport: { pqc: { profile: "hybrid-pqc" } } },
    ],
  });
  assert.deepEqual(groups, [
    { gateway: "gateway-a", count: 2, applications: [{ application: "ERP", count: 2, verifiedPqc: 1 }] },
    { gateway: "gateway-b", count: 1, applications: [{ application: "HR", count: 1, verifiedPqc: 0 }] },
  ]);
});

test("computer inventory edits cannot silently replace certificate or posture evidence", () => {
  const payload = RESOURCE_CONFIG.devices.toUpdatePayload(new FormValues({
    external_id: "asset-42",
    hostname: "FIN-LAP-42",
    serial_number: "SERIAL42",
    owner_identity_id: "123e4567-e89b-42d3-a456-426614174000",
    device_group: "Finance-Computers",
    certificate_serial: "DEADBEEF",
    posture_state: "compliant",
    status: "active",
  }));
  assert.deepEqual(payload, {
    external_id: "asset-42",
    hostname: "FIN-LAP-42",
    serial_number: "SERIAL42",
    owner_identity_id: "123e4567-e89b-42d3-a456-426614174000",
    device_group: "Finance-Computers",
  });
});

test("computer safety assessment flags fingerprint drift and expired credentials", () => {
  const now = Date.parse("2026-08-08T12:00:00.000Z");
  const assessment = deviceSafetyAssessment({
    hostname: "client-01",
    status: "active",
    posture_state: "compliant",
    certificate_status: "valid",
    certificate_not_after: "2026-08-07T12:00:00.000Z",
    last_seen_at: "2026-08-08T11:59:00.000Z",
    attributes: {
      ipv4_address: "10.60.0.41",
      mac_address: "02:11:22:33:44:55",
      device_install_binding_status: "device_install_hostname_mismatch",
    },
  }, now);
  assert.equal(assessment.tone, "danger");
  assert.equal(assessment.fingerprintInputsPresent, true);
  assert.ok(assessment.findings.some((finding) => finding.title === "Computer certificate has expired"));
  assert.ok(assessment.findings.some((finding) => finding.title === "Computer fingerprint changed"));
  assert.match(assessment.summary, /does not replace.*TPM attestation/u);
});

test("computer safety assessment ignores administrator-editable posture summaries", () => {
  const now = Date.parse("2026-08-08T12:00:00.000Z");
  const assessment = deviceSafetyAssessment({
    hostname: "client-01",
    status: "active",
    posture_state: "compliant",
    certificate_status: "valid",
    certificate_not_after: "2027-08-08T12:00:00.000Z",
    last_seen_at: "2026-08-08T11:59:00.000Z",
    attributes: {
      ipv4_address: "10.60.0.41",
      mac_address: "02:11:22:33:44:55",
      posture_telemetry: {
        assessment: "quarantine",
        auto_quarantined: true,
      },
    },
  }, now);

  assert.equal(
    assessment.findings.some((finding) =>
      finding.title.includes("Live fingerprint")),
    false,
  );
});

class FormValues {
  constructor(values) {
    this.values = new Map(Object.entries(values));
  }

  get(name) {
    return this.values.get(name) ?? null;
  }

  has(name) {
    return this.values.has(name) && this.values.get(name) !== false;
  }
}

test("application form serializes the backend control-plane contract", () => {
  const values = new FormValues({
    name: "ERP",
    fqdn: "ERP.Campus.Internal",
    business_owner: "Finance",
    technical_owner: "ERP Team",
    criticality: "high",
    vip_address: "10.40.61.10",
    listener_protocol: "tcp",
    listener_port: "8443",
    backend_name: "erp01",
    backend_host: "10.20.40.21",
    backend_port: "8080",
    backend_protocol: "http",
    health_check_path: "/health",
    tls_mode: "edge_tls",
    certificate_profile: "server_tls",
    logging_profile: "full",
  });

  assert.deepEqual(RESOURCE_CONFIG.applications.toPayload(values), {
    name: "ERP",
    fqdn: "erp.campus.internal",
    business_owner: "Finance",
    technical_owner: "ERP Team",
    criticality: "high",
    status: "draft",
    vip_address: "10.40.61.10",
    listener_protocol: "tcp",
    listener_port: 8443,
    backends: [{
      name: "erp01",
      host: "10.20.40.21",
      port: 8080,
      protocol: "http",
      health_check_path: "/health",
    }],
    tls_mode: "edge_tls",
    certificate_profile: "server_tls",
    logging_profile: "full",
    metadata: {},
  });
});

test("application registration does not present metadata as an access policy", () => {
  const applicationFieldNames = RESOURCE_CONFIG.applications.fields.map((field) => field.name);
  assert.equal(applicationFieldNames.includes("allowed_user_groups"), false);
  assert.equal(applicationFieldNames.includes("allowed_device_groups"), false);
  assert.match(RESOURCE_CONFIG.applications.description, /catalog and review/u);
  assert.match(RESOURCE_CONFIG.applications.description, /does not enforce access/u);
  assert.match(RESOURCE_CONFIG.applications.createDescription, /access rule/u);
});

test("application protection status never mistakes registration or publication for packet enforcement", () => {
  const approvedWithoutVip = applicationProtectionStatus({ status: "approved", vip_address: null });
  assert.equal(approvedWithoutVip.title, "Not enforced");
  assert.match(approvedWithoutVip.summary, /no frontend VIP/u);
  assert.match(approvedWithoutVip.summary, /not published/u);
  assert.match(approvedWithoutVip.guidance, /access rule/u);

  const draft = applicationProtectionStatus({ status: "draft", vip_address: "10.80.0.10" });
  assert.equal(draft.title, "Not enforced");
  assert.match(draft.summary, /does not enforce access/u);
  assert.match(draft.summary, /direct backend/u);

  const published = applicationProtectionStatus({ status: "published", vip_address: "10.80.0.10" });
  assert.match(published.title, /does not confirm protection/u);
  assert.match(published.summary, /published in the control plane/u);
  assert.match(published.summary, /does not block direct backend or LAN access/u);
  assert.match(published.guidance, /active VPN gateway/u);
  assert.match(published.guidance, /applied access rule/u);
  assert.match(published.guidance, /deny every direct bypass/u);
});

test("application details can start a real firewall policy with the application and legacy intent prefilled", () => {
  const values = applicationPolicyDraftValues({
    id: "921df09c-4c37-4243-8852-e7a987c44cfa",
    name: "DNS",
    fqdn: "dns.campus.example",
    metadata: {
      allowed_user_groups: ["Finance", "Finance"],
      allowed_device_groups: ["Managed-Laptops"],
      allowed_source_zones: ["managed_clients"],
    },
  });

  assert.equal(values.application_id, "921df09c-4c37-4243-8852-e7a987c44cfa");
  assert.equal(values.name, "DNS access");
  assert.equal(values.principal_mode, "SELECTED_GROUPS");
  assert.equal(values.allowed_user_groups, "Finance");
  assert.equal(values.allowed_device_groups, "Managed-Laptops");
  assert.equal(values.allowed_source_zones, "managed_clients");
  assert.equal(values.required_posture, "compliant");
  assert.equal(values.require_mfa, true);
  assert.equal(values.enabled, false);
});

test("application editing preserves lifecycle, flattens one backend, and does not discard existing metadata", () => {
  const application = {
    id: "921df09c-4c37-4243-8852-e7a987c44cfa",
    name: "DNS",
    fqdn: "dns.campus.example",
    business_owner: "ANU",
    technical_owner: "anu",
    criticality: "critical",
    status: "approved",
    vip_address: null,
    listener_protocol: "tcp",
    listener_port: 80,
    backends: [{ name: "ANU1", host: "192.0.2.101", port: 80, protocol: "http", health_check_path: "/health" }],
    tls_mode: "mtls",
    certificate_profile: "server_tls",
    logging_profile: "full",
    metadata: {
      allowed_user_groups: ["Finance"],
      allowed_device_groups: ["Managed-Laptops"],
      ticket: "CHG-42",
    },
  };
  const values = applicationFormValues(application);
  assert.equal(values.backend_host, "192.0.2.101");
  assert.equal(values.backend_protocol, "http");

  const form = new FormValues({ ...values, tls_mode: "edge_tls" });
  const payload = RESOURCE_CONFIG.applications.toUpdatePayload(form, application);
  assert.equal(payload.status, "approved");
  assert.equal(payload.tls_mode, "edge_tls");
  assert.deepEqual(payload.metadata, application.metadata);
});

test("application listener defaults to tcp/443 for simple demo submissions", () => {
  const payload = RESOURCE_CONFIG.applications.toPayload(new FormValues({}));
  assert.equal(payload.listener_protocol, "tcp");
  assert.equal(payload.listener_port, 443);

  const listenerColumn = RESOURCE_CONFIG.applications.columns.find((column) => column.label === "Listener");
  assert.equal(listenerColumn.value({ listener_protocol: "tcp", listener_port: 9443 }), "tcp/9443");
  assert.equal(listenerColumn.value({}), "tcp/443");
});

test("application listener form fixes the protocol and validates the full TCP port range", () => {
  const protocolField = RESOURCE_CONFIG.applications.fields.find((field) => field.name === "listener_protocol");
  assert.equal(protocolField.value, "tcp");
  assert.equal(protocolField.readOnly, true);

  for (const listener_port of ["0", "65536", "443.5", "not-a-port"]) {
    const errors = validateFormFields(
      RESOURCE_CONFIG.applications.fields,
      new FormValues({ listener_protocol: "tcp", listener_port }),
    );
    assert.match(errors.get("listener_port"), /whole number from 1 to 65535/);
  }

  const protocolErrors = validateFormFields(
    RESOURCE_CONFIG.applications.fields,
    new FormValues({ listener_protocol: "udp", listener_port: "443" }),
  );
  assert.equal(protocolErrors.get("listener_protocol"), "Frontend listener protocol must be tcp.");
});

test("application form rejects mTLS or re-encrypt with a plain HTTP backend", () => {
  for (const tls_mode of ["reencrypt", "mtls"]) {
    const errors = validateFormFields(
      RESOURCE_CONFIG.applications.fields,
      new FormValues({ tls_mode, backend_protocol: "http" }),
    );
    assert.equal(errors.get("backend_protocol"), "Re-encrypt and mTLS modes require an HTTPS backend.");
  }

  const edgeTlsErrors = validateFormFields(
    RESOURCE_CONFIG.applications.fields,
    new FormValues({ tls_mode: "edge_tls", backend_protocol: "http" }),
  );
  assert.equal(edgeTlsErrors.has("backend_protocol"), false);
});

test("policy form uses canonical backend field names and typed values", () => {
  const values = new FormValues({
    application_id: "app-1",
    name: "ERP finance",
    description: "Finance access",
    effect: "allow",
    priority: "200",
    enabled: "on",
    principal_mode: "SELECTED_GROUPS",
    allowed_identity_ids: "",
    allowed_user_groups: "Finance",
    allowed_device_ids: "22222222-2222-4222-8222-222222222222",
    allowed_device_groups: "Managed-Laptops",
    allowed_source_zones: "office_clients",
    required_posture: "compliant",
    require_mfa: "on",
    session_ttl_seconds: "3600",
  });
  const result = RESOURCE_CONFIG.policies.toPayload(values);
  assert.equal(result.application_id, "app-1");
  assert.equal(result.effect, "allow");
  assert.equal(result.priority, 200);
  assert.equal(result.enabled, true);
  assert.equal(result.require_mfa, true);
  assert.equal(result.principal_mode, "SELECTED_GROUPS");
  assert.deepEqual(result.allowed_identity_ids, []);
  assert.deepEqual(result.allowed_user_groups, ["Finance"]);
  assert.deepEqual(result.allowed_device_ids, ["22222222-2222-4222-8222-222222222222"]);
  assert.deepEqual(result.conditions, {});
});

test("policy form carries an approved change reference only when supplied", () => {
  const changeId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const values = new FormValues({
    application_id: "33333333-3333-4333-8333-333333333333",
    name: "Live firewall rule",
    description: "Apply exact device access",
    effect: "allow",
    priority: "100",
    principal_mode: "ANY_AUTHENTICATED_ON_DEVICE",
    allowed_identity_ids: "",
    allowed_user_groups: "",
    allowed_device_ids: "22222222-2222-4222-8222-222222222222",
    allowed_device_groups: "",
    allowed_source_zones: "demo-tunnel",
    required_posture: "compliant",
    session_ttl_seconds: "600",
    change_request_id: changeId,
  });
  assert.equal(RESOURCE_CONFIG.policies.toPayload(values).change_request_id, changeId);
  const invalid = validateFormFields(RESOURCE_CONFIG.policies.fields, new FormValues({ change_request_id: "not-a-uuid" }));
  assert.match(invalid.get("change_request_id"), /valid record UUID/u);
});

test("policy form enforces explicit principal and device selector semantics", () => {
  const broadValues = new FormValues({
    effect: "allow",
    principal_mode: "ANY_AUTHENTICATED_ON_DEVICE",
    allowed_identity_ids: "",
    allowed_user_groups: "",
    allowed_device_ids: "",
    allowed_device_groups: "",
  });
  const broadErrors = validateFormFields(RESOURCE_CONFIG.policies.fields, broadValues);
  assert.match(broadErrors.get("allowed_device_ids"), /registered computer or computer group/);
  assert.equal(broadErrors.has("allowed_identity_ids"), false);
  assert.equal(broadErrors.has("allowed_user_groups"), false);

  const selectedValues = new FormValues({
    effect: "allow",
    principal_mode: "SELECTED_IDENTITIES_OR_GROUPS",
    allowed_identity_ids: "11111111-1111-4111-8111-111111111111",
    allowed_user_groups: "",
    allowed_device_ids: "not-a-uuid",
    allowed_device_groups: "",
  });
  const selectedErrors = validateFormFields(RESOURCE_CONFIG.policies.fields, selectedValues);
  assert.match(selectedErrors.get("allowed_user_groups"), /requires at least one user group/);
  assert.match(selectedErrors.get("allowed_device_ids"), /valid record UUID/);

  const incoherentValues = new FormValues({
    effect: "deny",
    principal_mode: "SELECTED_GROUPS",
    allowed_identity_ids: "11111111-1111-4111-8111-111111111111",
    allowed_user_groups: "Finance",
    allowed_device_ids: "",
    allowed_device_groups: "",
  });
  const incoherentErrors = validateFormFields(RESOURCE_CONFIG.policies.fields, incoherentValues);
  assert.match(incoherentErrors.get("allowed_identity_ids"), /Clear identity IDs/);

  const accidentalGlobalDeny = new FormValues({
    effect: "deny",
    principal_mode: "ANY_AUTHENTICATED_ON_DEVICE",
    allowed_identity_ids: "",
    allowed_user_groups: "",
    allowed_device_ids: "",
    allowed_device_groups: "",
  });
  const globalDenyErrors = validateFormFields(RESOURCE_CONFIG.policies.fields, accidentalGlobalDeny);
  assert.match(globalDenyErrors.get("allowed_device_ids"), /would block everyone/u);
});

test("change request rollback steps match the strict JSON-object schema", () => {
  const values = new FormValues({
    title: "Publish ERP",
    description: "Publish the approved application",
    resource_type: "application",
    resource_id: "123e4567-e89b-42d3-a456-426614174000",
    external_change_id: "CHG-2026-0042",
    evidence_sha256: "a".repeat(64),
    proposed_change: '{"expected_version":4,"status":"published"}',
    rollback: "Disable virtual service\nRestore previous DNS record",
    implementation_start: "2026-07-20T22:00",
    implementation_end: "2026-07-20T23:00",
  });
  const result = RESOURCE_CONFIG["change-requests"].toPayload(values);
  assert.deepEqual(result.rollback_plan, [
    { step: "Disable virtual service" },
    { step: "Restore previous DNS record" },
  ]);
  assert.deepEqual(result.proposed_change, { expected_version: 4, status: "published" });
  assert.equal(result.external_change_id, "CHG-2026-0042");
  assert.equal(result.evidence_sha256, "a".repeat(64));
  assert.match(result.implementation_start, /Z$/);
  assert.match(result.implementation_end, /Z$/);
});

test("approval draft helper creates only current-state exact application and policy changes", () => {
  const application = { version: 7, status: "approved" };
  assert.deepEqual(reviewedChangeOptions("application", application), [
    { value: "application-status:published", label: "Publish application" },
    { value: "application-status:network_review", label: "Send to network review" },
    { value: "application-status:retired", label: "Retire application" },
  ]);
  assert.deepEqual(
    buildReviewedChangeDraft("application", application, "application-status:published"),
    {
      summary: "Application state: approved -> published",
      proposed_change: { expected_version: 7, status: "published" },
    },
  );

  const policy = { version: 4, enabled: true };
  assert.deepEqual(reviewedChangeOptions("policy", policy), [
    { value: "policy-enabled:false", label: "Turn off access rule" },
  ]);
  assert.deepEqual(buildReviewedChangeDraft("policy", policy, "policy-enabled:false").proposed_change, {
    expected_version: 4,
    enabled: false,
  });
  assert.throws(
    () => buildReviewedChangeDraft("application", application, "application-status:suspended"),
    /not valid/u,
  );
  assert.deepEqual(reviewedChangeOptions("device", { version: 1 }), []);
});

test("approval UX keeps independent evidence and exact JSON mandatory", () => {
  const fields = RESOURCE_CONFIG["change-requests"].fields;
  assert.equal(fields.find((field) => field.name === "external_change_id").required, true);
  assert.equal(fields.find((field) => field.name === "evidence_sha256").required, true);
  assert.equal(fields.find((field) => field.name === "proposed_change").required, true);

  const errors = validateFormFields(fields, new FormValues({
    external_change_id: "CHG-2026-0042",
    evidence_sha256: "not-a-digest",
    proposed_change: "[]",
  }));
  assert.match(errors.get("evidence_sha256"), /64-character SHA-256/u);
  assert.match(errors.get("proposed_change"), /JSON object/u);
});

test("approval review readiness explains missing evidence and separation of duties", () => {
  const ready = {
    status: "submitted",
    requested_by: "admin-a",
    resource_type: "application",
    resource_id: "123e4567-e89b-42d3-a456-426614174000",
    external_change_id: "CHG-42",
    evidence_sha256: "a".repeat(64),
    proposed_change: { expected_version: 4, status: "published" },
    rollback_plan: [{ step: "Restore the previous listener" }],
    implementation_start: "2026-08-10T10:00:00.000Z",
    implementation_end: "2026-08-10T11:00:00.000Z",
  };
  assert.deepEqual(approvalReviewReadiness(ready, Date.parse("2026-08-09T10:00:00.000Z")), {
    label: "Ready for independent review",
    tone: "info",
    blockers: [],
  });
  const sameApprover = approvalReviewReadiness({ ...ready, status: "approved", approved_by: "admin-a" }, Date.parse("2026-08-09T10:00:00.000Z"));
  assert.ok(sameApprover.blockers.includes("different named approver"));
  const incomplete = approvalReviewReadiness({ status: "submitted" }, Date.parse("2026-08-09T10:00:00.000Z"));
  assert.equal(incomplete.label, "Needs review information");
  assert.ok(incomplete.blockers.includes("external ticket"));
});

test("configuration downloads distinguish metadata readiness from cryptographic verification", () => {
  const artifact = {
    id: "123e4567-e89b-42d3-a456-426614174000",
    application_id: "223e4567-e89b-42d3-a456-426614174000",
    generation: 8,
    sha256: "b".repeat(64),
    signature: "signed-response",
    signature_algorithm: "Ed25519",
    signing_key_id: "campus-policy-2026",
    content: {
      artifact: {
        id: "123e4567-e89b-42d3-a456-426614174000",
        application_id: "223e4567-e89b-42d3-a456-426614174000",
        generation: 8,
        valid_until: "2026-08-10T11:00:00.000Z",
      },
    },
  };
  assert.deepEqual(artifactVerificationReadiness(artifact, Date.parse("2026-08-09T10:00:00.000Z")), {
    label: "Ready for independent verification",
    tone: "info",
    blockers: [],
    validUntil: "2026-08-10T11:00:00.000Z",
  });
  assert.equal(artifactVerificationReadiness(artifact, Date.parse("2026-08-11T10:00:00.000Z")).label, "Expired - generate again");
  assert.equal(artifactVerificationReadiness({ ...artifact, sha256: "bad" }).label, "Metadata incomplete");
  assert.equal(isArtifactEligibleApplication({ status: "approved" }), true);
  assert.equal(isArtifactEligibleApplication({ status: "draft" }), false);
});

test("local identity passwords are optional but enforce the 15-character creation policy", () => {
  const shortValues = new FormValues({
    username: "operator.one",
    display_name: "Operator One",
    kind: "user",
    department: "Operations",
    groups: "Operators",
    password: "too-short",
  });
  const errors = validateFormFields(RESOURCE_CONFIG.identities.fields, shortValues);
  assert.match(errors.get("password"), /at least 15 characters/);

  const strongValues = new FormValues({
    username: "operator.one",
    display_name: "Operator One",
    kind: "user",
    department: "Operations",
    groups: "Operators",
    roles: "Operator, operator, AUDITOR",
    password: "a-long-local-passphrase",
    provision_totp: "on",
  });
  const payload = RESOURCE_CONFIG.identities.toPayload(strongValues);
  assert.equal(payload.password, "a-long-local-passphrase");
  assert.equal(payload.provision_totp, true);
  assert.deepEqual(payload.roles, ["operator", "auditor"]);
});

test("cross-field windows and known administrative roles fail before submission", () => {
  const deviceValues = new FormValues({
    external_id: "asset-1",
    hostname: "asset-1",
    device_group: "Managed",
    certificate_serial: "A1B2",
    certificate_not_before: "2026-07-14T10:00",
    certificate_not_after: "2026-07-14T09:00",
    posture_state: "compliant",
    status: "active",
  });
  const deviceErrors = validateFormFields(RESOURCE_CONFIG.devices.fields, deviceValues);
  assert.match(deviceErrors.get("certificate_not_after"), /later than/);

  const changeValues = new FormValues({
    title: "Window validation",
    description: "Validate the implementation window",
    resource_type: "configuration",
    implementation_start: "2026-07-14T10:00",
    implementation_end: "2026-07-14T10:00",
    proposed_change: "No-op",
    rollback: "No-op",
  });
  const changeErrors = validateFormFields(RESOURCE_CONFIG["change-requests"].fields, changeValues);
  assert.match(changeErrors.get("implementation_end"), /later than/);

  const identityValues = new FormValues({
    username: "admin.one",
    display_name: "Admin One",
    kind: "user",
    department: "Operations",
    groups: "Operators",
    roles: "unrecognized_role",
  });
  const identityErrors = validateFormFields(RESOURCE_CONFIG.identities.fields, identityValues);
  assert.match(identityErrors.get("roles"), /not recognized/);
});

test("form validation catches required and security-sensitive address fields", () => {
  const values = new FormValues({
    name: "ERP",
    fqdn: "not a fqdn",
    backend_host: "999.4.3.2",
  });
  const errors = validateFormFields(RESOURCE_CONFIG.applications.fields, values);
  assert.equal(errors.get("fqdn"), "Enter a valid fully qualified domain name.");
  assert.equal(errors.get("backend_host"), "Enter a valid IPv4 address.");
  assert.match(errors.get("business_owner"), /required/);
});

test("normalizers tolerate documented snake-case fields", () => {
  assert.deepEqual(normalizeSession({ user: {
    id: "u-1",
    username: "security.admin",
    display_name: "Security Admin",
    roles: ["security_admin"],
  } }), {
    id: "u-1",
    name: "Security Admin",
    username: "security.admin",
    role: "Security Admin",
  });

  assert.equal(normalizeSession({
    identity: {
      id: "u-2",
      username: "network.operator",
      display_name: "Network Operator",
    },
    roles: ["network_admin"],
  }).role, "Network Admin");
  assert.equal(displayText(["Finance", "ERP-Admins"]), "Finance, ERP-Admins");
});

test("safe utility validation, search, routes, and status tones are deterministic", () => {
  assert.equal(isFqdn("erp.campus.internal"), true);
  assert.equal(isFqdn("http://erp"), false);
  assert.equal(isIpv4("10.20.40.21"), true);
  assert.equal(isIpv4("10.20.40.999"), false);
  assert.equal(isIpAddress("2001:db8::10"), true);
  assert.equal(isIpAddress("2001:::10"), false);
  assert.deepEqual(splitList("Finance, ERP-Admins\nAuditors"), ["Finance", "ERP-Admins", "Auditors"]);
  assert.equal(includesSearch({ name: "ERP", owner: { department: "Finance" } }, "finance"), true);
  assert.equal(parseRoute("#/audit?status=success", ["dashboard", "audit"]), "audit");
  assert.equal(parseRoute("#/not-found", ["dashboard", "audit"]), "dashboard");
  assert.equal(statusTone("published"), "success");
  assert.equal(statusTone("revoked"), "danger");
});
