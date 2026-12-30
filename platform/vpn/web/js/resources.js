import { displayText, isFqdn, isIpAddress, isIpv4, pick, recordId, splitList } from "./utils.js";

export const ROUTES = Object.freeze({
  dashboard: {
    title: "Dashboard",
    eyebrow: "Operational overview",
  },
  applications: {
    title: "Applications",
    eyebrow: "Application registry",
  },
  devices: {
    title: "Computers",
    eyebrow: "Device posture",
  },
  identities: {
    title: "Identities",
    eyebrow: "Identity mappings",
  },
  policies: {
    title: "Access rules",
    eyebrow: "Who can use what",
  },
  gateways: {
    title: "VPN gateways",
    eyebrow: "Data plane",
  },
  connections: {
    title: "Secure connections",
    eyebrow: "Live VPN tunnels",
  },
  integrations: {
    title: "HexDNS and key readiness",
    eyebrow: "Integration health",
  },
  "change-requests": {
    title: "Approvals",
    eyebrow: "Governance",
  },
  audit: {
    title: "Activity history",
    eyebrow: "Governance",
  },
  artifacts: {
    title: "Configuration downloads",
    eyebrow: "Deployment outputs",
  },
});

const stringValue = (formData, key) => String(formData.get(key) ?? "").trim();
const listValue = (formData, key) => {
  if (typeof formData.getAll === "function") {
    const selected = formData.getAll(key).map((value) => String(value).trim()).filter(Boolean);
    if (selected.length > 1) return [...new Set(selected)];
  }
  return uniqueList(stringValue(formData, key));
};
const numberValue = (formData, key, fallback) => {
  const raw = formData.get(key);
  if (raw === null || String(raw).trim() === "") return fallback;
  const value = Number(raw);
  return Number.isFinite(value) ? value : fallback;
};
const timestampValue = (formData, key) => {
  const raw = stringValue(formData, key);
  if (!raw) return null;
  const date = new Date(raw);
  return Number.isNaN(date.valueOf()) ? raw : date.toISOString();
};

const fqdnValidation = (value) => isFqdn(value) ? "" : "Enter a valid fully qualified domain name.";
const uuidValidation = (value) => /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  ? ""
  : "Enter a valid record UUID.";
const timestampValidation = (value) => Number.isNaN(new Date(value).valueOf()) ? "Enter a valid date and time." : "";
const uniqueList = (value) => [...new Set(splitList(value))];
const KNOWN_ROLES = new Set(["admin", "security_admin", "network_admin", "app_admin", "operator", "auditor"]);
const normalizedRoles = (value) => [...new Set(splitList(value).map((role) => role.toLowerCase()))];
const listValidation = (maxItems, maxItemLength, options = {}) => (value) => {
  const items = options.normalize ? options.normalize(value) : uniqueList(value);
  if (!items.length) return "Enter at least one value.";
  if (items.length > maxItems) return `Enter no more than ${maxItems} values.`;
  if (items.some((item) => item.length > maxItemLength)) return `Each value must not exceed ${maxItemLength} characters.`;
  if (options.allowed && items.some((item) => !options.allowed.has(item))) return "One or more values are not recognized.";
  return "";
};
const uuidListValidation = (maxItems) => (value) => {
  const items = uniqueList(value);
  if (items.length > maxItems) return `Enter no more than ${maxItems} values.`;
  return items.some((item) => uuidValidation(item))
    ? "Every value must be a valid record UUID."
    : "";
};
const identitySelectorValidation = (selectorKind) => (value, formData) => {
  const mode = stringValue(formData, "principal_mode");
  const selected = selectorKind === "identities"
    ? ["SELECTED_IDENTITIES", "SELECTED_IDENTITIES_OR_GROUPS"].includes(mode)
    : ["SELECTED_GROUPS", "SELECTED_IDENTITIES_OR_GROUPS"].includes(mode);
  const items = uniqueList(value);
  if (selected && !items.length) {
    return selectorKind === "identities"
      ? "This principal mode requires at least one exact identity ID."
      : "This principal mode requires at least one user group.";
  }
  if (!selected && items.length) {
    return `Clear ${selectorKind === "identities" ? "identity IDs" : "user groups"} or choose a matching principal mode.`;
  }
  return selectorKind === "identities"
    ? uuidListValidation(500)(value)
    : (items.length ? listValidation(200, 100)(value) : "");
};
const exactDeviceValidation = (value, formData) => {
  const items = uniqueList(value);
  const groups = uniqueList(stringValue(formData, "allowed_device_groups"));
  const effect = stringValue(formData, "effect");
  const principalMode = stringValue(formData, "principal_mode");
  if (effect === "allow" && !items.length && !groups.length) {
    return "Choose at least one registered computer or computer group for an allow rule.";
  }
  if (effect === "deny" && principalMode === "ANY_AUTHENTICATED_ON_DEVICE" && !items.length && !groups.length) {
    return "Choose at least one computer or computer group. A deny rule with no people or computers would block everyone.";
  }
  return uuidListValidation(500)(value);
};
const deviceGroupValidation = (value, formData) => {
  const groups = uniqueList(value);
  const devices = uniqueList(stringValue(formData, "allowed_device_ids"));
  if (stringValue(formData, "effect") === "allow" && !groups.length && !devices.length) {
    return "Choose at least one registered computer or computer group for an allow rule.";
  }
  return groups.length ? listValidation(200, 100)(value) : "";
};
const endAfter = (startField, message) => (value, formData) => {
  const invalidTimestamp = timestampValidation(value);
  if (invalidTimestamp) return invalidTimestamp;
  const start = stringValue(formData, startField);
  if (start && !Number.isNaN(new Date(start).valueOf()) && new Date(value) <= new Date(start)) return message;
  return "";
};
const jsonObjectValidation = (value) => {
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? "" : "Enter a JSON object.";
  } catch {
    return "Enter valid JSON.";
  }
};
const sha256Validation = (value) => /^[a-f0-9]{64}$/i.test(value) ? "" : "Enter a 64-character SHA-256 digest.";

const APPLICATION_REVIEW_TRANSITIONS = Object.freeze({
  draft: ["security_review", "retired"],
  security_review: ["network_review", "draft", "retired"],
  network_review: ["approved", "security_review", "retired"],
  approved: ["published", "network_review", "retired"],
  published: ["suspended", "retired"],
  suspended: ["published", "retired"],
  retired: [],
});

const REVIEWED_STATE_LABELS = Object.freeze({
  draft: "Return to draft",
  security_review: "Send to security review",
  network_review: "Send to network review",
  approved: "Mark review complete",
  published: "Publish application",
  suspended: "Suspend application",
  retired: "Retire application",
});

/**
 * Returns only common exact changes that are valid from the selected record's
 * current state. The returned value is a UI draft aid; the API still verifies
 * the exact JSON, current version, approval window, evidence digest and
 * separation of duties.
 */
export function reviewedChangeOptions(resourceType, record = {}) {
  const version = Number(record.version);
  if (!Number.isInteger(version) || version < 1) return [];
  if (resourceType === "application") {
    const current = String(record.status ?? "").trim().toLowerCase();
    return (APPLICATION_REVIEW_TRANSITIONS[current] ?? []).map((target) => ({
      value: `application-status:${target}`,
      label: REVIEWED_STATE_LABELS[target] ?? `Move application to ${target}`,
    }));
  }
  if (resourceType === "policy" && typeof record.enabled === "boolean") {
    return [{
      value: `policy-enabled:${String(!record.enabled)}`,
      label: record.enabled ? "Turn off access rule" : "Turn on access rule",
    }];
  }
  return [];
}

export function buildReviewedChangeDraft(resourceType, record = {}, action) {
  const version = Number(record.version);
  if (!Number.isInteger(version) || version < 1) {
    throw new TypeError("A current record version is required to build an exact change.");
  }
  const permitted = reviewedChangeOptions(resourceType, record).find((option) => option.value === action);
  if (!permitted) throw new TypeError("The selected common change is not valid for this record.");

  if (resourceType === "application") {
    const target = String(action).slice("application-status:".length);
    return {
      summary: `Application state: ${String(record.status)} -> ${target}`,
      proposed_change: { expected_version: version, status: target },
    };
  }

  const enabled = String(action).slice("policy-enabled:".length) === "true";
  return {
    summary: `Access rule: ${record.enabled ? "on" : "off"} -> ${enabled ? "on" : "off"}`,
    proposed_change: { expected_version: version, enabled },
  };
}

const AUDIT_ACTION_LABELS = Object.freeze({
  "auth.login": "Signed in",
  "auth.login.mfa": "Verified sign-in",
  "auth.logout": "Signed out",
  "application.create": "Registered application",
  "application.update": "Changed application",
  "application.publish": "Published application",
  "device.create": "Registered computer",
  "device.update": "Changed computer safety state",
  "device.security_revoke": "Permanently revoked computer certificate",
  "device_posture.check_in": "Checked computer fingerprint and safety controls",
  "device_posture.finding_acknowledge": "Acknowledged computer safety finding",
  "identity.create": "Added identity",
  "identity.update": "Changed identity",
  "policy.create": "Created access rule",
  "policy.update": "Changed access rule",
  "policy.decide": "Checked application access",
  "change_request.create": "Requested approval",
  "change_request.submitted": "Submitted approval request",
  "change_request.approved": "Approved change request",
  "change_request.rejected": "Rejected change request",
  "change_request.applied": "Recorded applied change",
  "change_request.rolled_back": "Recorded rolled-back change",
  "configuration_artifact.generate": "Prepared configuration download",
  "device_certificate.enroll": "Enrolled computer certificate",
  "device_certificate.renew": "Renewed computer certificate",
  "device_certificate.revoke": "Revoked computer certificate",
  "tunnel.assertion.issue": "Authorized secure connection",
  "tunnel.assertion.redeem": "Opened secure connection",
  "tunnel.session.terminate_by_admin": "Administrator ended connection",
  "tunnel.session.terminate_by_gateway": "Gateway ended connection",
  "tunnel.gateway.desired_state.set": "Changed gateway state",
});

export function friendlyAuditAction(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return "Activity recorded";
  if (AUDIT_ACTION_LABELS[raw]) return AUDIT_ACTION_LABELS[raw];
  const words = raw.replace(/[._-]+/g, " ").replace(/\s+/g, " ").trim();
  return words ? `${words[0].toUpperCase()}${words.slice(1)}` : "Activity recorded";
}

function boundedAuditText(value, maxLength = 240) {
  if (typeof value !== "string" && typeof value !== "number") return "";
  return String(value).replace(/\s+/gu, " ").trim().slice(0, maxLength);
}

/**
 * Audit payloads can come from the list endpoint or a dashboard adapter. The
 * former uses actor_id while the latter may provide a nested actor object.
 * Normalize both so a named actor never silently collapses to "System".
 */
export function auditActorLabel(event = {}) {
  const nested = event.actor && typeof event.actor === "object" && !Array.isArray(event.actor)
    ? event.actor
    : null;
  const candidate = nested
    ? pick(nested, "display_name", "displayName", "name", "username", "subject")
      ?? pick(event, "actor_name", "display_name", "username")
      ?? pick(nested, "actor_id", "id")
    : typeof event.actor === "string"
      ? event.actor
      : pick(event, "actor_name", "display_name", "username", "actor_id", "user_id");
  const label = boundedAuditText(candidate);
  if (label) return label;
  const actorType = boundedAuditText(pick(nested, "type", "actor_type") ?? event.actor_type).toLowerCase();
  if (actorType === "anonymous") return "Anonymous user";
  if (actorType === "service") return "Service account";
  if (actorType === "identity") return "Named administrator";
  return "System";
}

export function auditActorContext(event = {}) {
  const nested = event.actor && typeof event.actor === "object" && !Array.isArray(event.actor)
    ? event.actor
    : null;
  const rawType = boundedAuditText(pick(nested, "type", "actor_type") ?? event.actor_type).toLowerCase();
  const typeLabel = {
    anonymous: "Unauthenticated request",
    identity: "Named identity",
    service: "Service identity",
    system: "System process",
  }[rawType] ?? "Actor type not reported";
  const sourceIp = boundedAuditText(pick(event, "source_ip", "sourceIp"), 80);
  return sourceIp ? `${typeLabel} - source ${sourceIp}` : typeLabel;
}

export function auditOutcome(event = {}) {
  const result = boundedAuditText(pick(event, "result", "status", "decision"), 40).toLowerCase();
  const details = event.details && typeof event.details === "object" && !Array.isArray(event.details)
    ? event.details
    : {};
  const rawCode = boundedAuditText(
    pick(event, "error_code", "reason_code", "denial_reason")
      ?? pick(details, "error_code", "reason_code", "denial_reason", "reason"),
    120,
  );
  const rawMessage = boundedAuditText(
    pick(event, "error_message", "reason_message")
      ?? pick(details, "error_message", "reason_message", "message"),
  );
  const label = {
    success: "Succeeded",
    failure: "Failed",
    failed: "Failed",
    denied: "Blocked",
    deny: "Blocked",
  }[result] ?? (result ? friendlyAuditAction(result) : "Recorded");
  const tone = ["failure", "failed", "denied", "deny"].includes(result)
    ? "danger"
    : result === "success"
      ? "success"
      : "neutral";
  const code = rawCode ? friendlyAuditAction(rawCode) : "";
  const detail = [code, rawMessage && rawMessage.toLowerCase() !== rawCode.toLowerCase() ? rawMessage : ""]
    .filter(Boolean)
    .join(": ");
  return { label, tone, detail };
}

function friendlyIdentityName(identity = {}) {
  const name = displayText(pick(identity, "display_name", "displayName", "name"), "");
  const username = displayText(pick(identity, "username", "user_name"), "");
  if (name && username && name.toLowerCase() !== username.toLowerCase()) return `${name} (${username})`;
  return name || username;
}

function identityNames(identities) {
  return new Map((Array.isArray(identities) ? identities : []).flatMap((identity) => {
    const id = recordId(identity, "identities");
    const label = friendlyIdentityName(identity);
    return id && label ? [[id, label]] : [];
  }));
}

export function attachAuditIdentityNames(collection, identities) {
  const byId = identityNames(identities);
  return {
    ...collection,
    items: (Array.isArray(collection?.items) ? collection.items : []).map((event) => {
      const nested = event.actor && typeof event.actor === "object" && !Array.isArray(event.actor) ? event.actor : null;
      const actorId = displayText(pick(nested, "actor_id", "id") ?? pick(event, "actor_id", "user_id"), "");
      const actorName = byId.get(actorId);
      return actorName ? { ...event, actor_name: actorName } : event;
    }),
  };
}

export function attachApprovalIdentityNames(collection, identities) {
  const byId = identityNames(identities);
  return {
    ...collection,
    items: (Array.isArray(collection?.items) ? collection.items : []).map((change) => ({
      ...change,
      requested_by_display_name: byId.get(String(change?.requested_by ?? "")) ?? null,
      approved_by_display_name: byId.get(String(change?.approved_by ?? "")) ?? null,
    })),
  };
}

function shortConnectionApplicationId(value) {
  const id = String(value ?? "").trim();
  if (!id) return "Not reported";
  if (id.length <= 16) return id;
  return `${id.slice(0, 8)}...${id.slice(-4)}`;
}

export function connectionApplicationLabel(session) {
  const friendly = String(session?.application_display_name ?? session?.application_name ?? session?.application_fqdn ?? "").trim();
  if (friendly) return friendly;
  const id = String(session?.application_id ?? "").trim();
  return id ? `Application ${shortConnectionApplicationId(id)}` : "Application not reported";
}

export function attachConnectionApplicationNames(collection, applications) {
  const byId = new Map((Array.isArray(applications) ? applications : []).map((application) => [String(application?.id ?? ""), application]));
  return {
    ...collection,
    items: (Array.isArray(collection?.items) ? collection.items : []).map((session) => {
      const application = byId.get(String(session?.application_id ?? ""));
      if (!application) return session;
      const name = String(application.name ?? "").trim();
      const fqdn = String(application.fqdn ?? "").trim();
      return {
        ...session,
        application_display_name: name && fqdn ? `${name} - ${fqdn}` : name || fqdn,
      };
    }),
  };
}

export function secureConnectionGroups(collection = {}) {
  const gateways = new Map();
  for (const session of Array.isArray(collection.items) ? collection.items : []) {
    if (String(session?.status ?? "").toLowerCase() !== "active") continue;
    const gatewayName = displayText(session.gateway_id, "Gateway not reported");
    if (!gateways.has(gatewayName)) gateways.set(gatewayName, { gateway: gatewayName, count: 0, applications: new Map() });
    const gateway = gateways.get(gatewayName);
    gateway.count += 1;
    const application = connectionApplicationLabel(session);
    if (!gateway.applications.has(application)) {
      gateway.applications.set(application, { application, count: 0, verifiedPqc: 0 });
    }
    const applicationGroup = gateway.applications.get(application);
    applicationGroup.count += 1;
    if (session?.transport?.pqc?.profile === "hybrid-pqc") applicationGroup.verifiedPqc += 1;
  }
  return [...gateways.values()]
    .map((gateway) => ({
      gateway: gateway.gateway,
      count: gateway.count,
      applications: [...gateway.applications.values()].sort((left, right) => left.application.localeCompare(right.application)),
    }))
    .sort((left, right) => left.gateway.localeCompare(right.gateway));
}

export function approvalReviewReadiness(change = {}, now = Date.now()) {
  const blockers = [];
  const status = String(change.status ?? "draft").toLowerCase();
  const evidence = String(change.evidence_sha256 ?? "").toLowerCase();
  const rollback = Array.isArray(change.rollback_plan)
    ? change.rollback_plan.filter((entry) => boundedAuditText(entry?.step))
    : [];
  const proposedChange = change.proposed_change;
  const start = Date.parse(String(change.implementation_start ?? ""));
  const end = Date.parse(String(change.implementation_end ?? ""));
  if (!boundedAuditText(change.requested_by)) blockers.push("named requester");
  if (!boundedAuditText(change.external_change_id)) blockers.push("external ticket");
  if (!/^[a-f0-9]{64}$/u.test(evidence)) blockers.push("valid evidence fingerprint");
  if (!proposedChange || typeof proposedChange !== "object" || Array.isArray(proposedChange)) blockers.push("exact machine-readable change");
  if (!rollback.length) blockers.push("rollback steps");
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) blockers.push("valid implementation window");
  else if (Number(now) >= end && ["draft", "submitted", "approved"].includes(status)) blockers.push("a new implementation window");
  if (["application", "policy"].includes(String(change.resource_type ?? "")) && !boundedAuditText(change.resource_id)) {
    blockers.push("affected record");
  }
  const requiresApprover = ["approved", "applied", "rolled_back"].includes(status);
  if (requiresApprover && (!change.approved_by || change.approved_by === change.requested_by)) {
    blockers.push("different named approver");
  }
  if (blockers.length) return { label: "Needs review information", tone: "warning", blockers };
  if (status === "applied") return { label: "Change recorded as applied", tone: "success", blockers };
  if (status === "rolled_back") return { label: "Rollback recorded", tone: "warning", blockers };
  if (requiresApprover) return { label: "Independent approval recorded", tone: "success", blockers };
  if (status === "submitted") return { label: "Ready for independent review", tone: "info", blockers };
  if (status === "rejected") return { label: "Review completed - rejected", tone: "danger", blockers };
  return { label: "Ready to submit", tone: "success", blockers };
}

export function artifactVerificationReadiness(artifact = {}, now = Date.now()) {
  const blockers = [];
  const metadata = artifact.content?.artifact && typeof artifact.content.artifact === "object"
    ? artifact.content.artifact
    : {};
  const sha256 = String(artifact.sha256 ?? "").toLowerCase();
  const algorithm = String(artifact.signature_algorithm ?? "");
  const validUntil = Date.parse(String(metadata.valid_until ?? ""));
  if (!/^[a-f0-9]{64}$/u.test(sha256)) blockers.push("SHA-256 digest");
  if (!boundedAuditText(artifact.signature, 100_000)) blockers.push("signature");
  if (!boundedAuditText(artifact.signing_key_id)) blockers.push("signing key ID");
  if (!["Ed25519", "SignedEnvelopeV2"].includes(algorithm)) blockers.push("recognized signature format");
  if (!boundedAuditText(metadata.id) || metadata.id !== artifact.id) blockers.push("matching artifact identity");
  if (!boundedAuditText(metadata.application_id) || metadata.application_id !== artifact.application_id) blockers.push("matching application identity");
  if (!Number.isSafeInteger(metadata.generation) || metadata.generation !== artifact.generation) blockers.push("matching generation");
  if (!Number.isFinite(validUntil)) blockers.push("signed verification deadline");
  if (blockers.length) return { label: "Metadata incomplete", tone: "warning", blockers, validUntil: null };
  if (Number(now) >= validUntil) return {
    label: "Expired - generate again",
    tone: "danger",
    blockers: ["a current signed verification window"],
    validUntil: metadata.valid_until,
  };
  return { label: "Ready for independent verification", tone: "info", blockers, validUntil: metadata.valid_until };
}

export function isArtifactEligibleApplication(application = {}) {
  return ["approved", "published", "suspended", "retired"].includes(String(application.status ?? "").toLowerCase());
}

export function deviceSafetyAssessment(device = {}, now = Date.now()) {
  const findings = [];
  const add = (severity, title, guidance) => findings.push({ severity, title, guidance });
  const attributes = device.attributes && typeof device.attributes === "object" && !Array.isArray(device.attributes)
    ? device.attributes
    : {};
  const status = String(device.status ?? "unknown").toLowerCase();
  const posture = String(device.posture_state ?? "unknown").toLowerCase();
  const certificateStatus = String(device.certificate_status ?? "unknown").toLowerCase();

  if (["lost", "revoked", "retired"].includes(status)) {
    add("danger", `Computer is ${status}`, "Keep access blocked. Re-enroll only after ownership and incident checks are complete.");
  } else if (status === "quarantined") {
    add("warning", "Computer is quarantined", "Review its collected details and approve it only if they match the physical computer.");
  } else if (status !== "active") {
    add("warning", "Computer is not active", "Review its lifecycle state before assigning application access.");
  }

  if (posture === "noncompliant") {
    add("danger", "Safety checks failed", "Keep access blocked and remediate the endpoint before marking it compliant.");
  } else if (posture !== "compliant") {
    add("warning", "Safety checks are not confirmed", "Collect a fresh posture result before granting access.");
  }

  if (certificateStatus === "revoked" || device.certificate_revoked_at) {
    add("danger", "Computer certificate is revoked", "Do not restore access by changing only the computer state; perform a governed certificate re-enrollment.");
  } else if (certificateStatus !== "valid") {
    add("warning", "Certificate state is unknown", "Verify the enrolled certificate and revocation state.");
  }

  const nowMs = Number(now);
  const certificateExpiry = Date.parse(String(device.certificate_not_after ?? ""));
  if (!Number.isFinite(certificateExpiry)) {
    add("warning", "Certificate expiry is unavailable", "Check the certificate lifecycle record before allowing a new connection.");
  } else if (certificateExpiry <= nowMs) {
    add("danger", "Computer certificate has expired", "Renew or re-enroll the certificate before reconnecting.");
  } else if (certificateExpiry - nowMs <= 14 * 24 * 60 * 60 * 1000) {
    add("warning", "Computer certificate expires soon", "Schedule renewal before the displayed expiry time.");
  }

  const hostname = String(device.hostname ?? "").trim();
  const ipv4 = String(attributes.ipv4_address ?? "").trim();
  const mac = String(attributes.mac_address ?? "").trim();
  const fingerprintInputsPresent = Boolean(hostname && isIpv4(ipv4) && /^(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}$/.test(mac));
  if (!fingerprintInputsPresent) {
    add("warning", "Installation fingerprint is incomplete", "Re-run the computer collector so hostname, approved IPv4 address, and physical adapter address can be bound to its installer.");
  }

  const bindingStatus = String(attributes.device_install_binding_status ?? "").trim();
  if (bindingStatus && !["ok", "device_install_binding_not_configured"].includes(bindingStatus)) {
    add("danger", "Computer fingerprint changed", "The client reported an installation-binding mismatch. Keep it quarantined and compare the physical device before issuing a new installer.");
  }

  const lastSeen = Date.parse(String(device.last_seen_at ?? ""));
  if (!Number.isFinite(lastSeen)) {
    add("warning", "Computer has not reported in", "Confirm client installation and its first authenticated connection.");
  } else if (nowMs - lastSeen > 24 * 60 * 60 * 1000) {
    add("warning", "Computer report is stale", "Check network status and the Windows client before relying on this record.");
  } else if (lastSeen > nowMs + 5 * 60 * 1000) {
    add("warning", "Computer report time is in the future", "Check trusted time synchronization on the endpoint and control plane.");
  }

  const hasDanger = findings.some((finding) => finding.severity === "danger");
  const hasWarning = findings.some((finding) => finding.severity === "warning");
  return {
    tone: hasDanger ? "danger" : hasWarning ? "warning" : "success",
    title: hasDanger ? "Action required" : hasWarning ? "Review recommended" : "No stored safety issue detected",
    summary: "This automatic check uses the latest control-plane record and its certificate-authenticated posture summary when available. It does not replace remotely verified TPM attestation, SIEM correlation, or physical custody checks.",
    fingerprintInputsPresent,
    findings,
  };
}

function friendlyAuditResource(value) {
  const raw = String(value ?? "").trim();
  const labels = {
    application: "Application",
    device: "Computer",
    device_posture_finding: "Computer safety finding",
    identity: "Identity",
    policy: "Access rule",
    change_request: "Approval",
    configuration_artifact: "Configuration download",
    tunnel_session: "Secure connection",
    gateway: "VPN gateway",
    session: "Sign-in session",
  };
  return labels[raw] ?? (raw ? friendlyAuditAction(raw) : "System");
}

const APPLICATION_FIELDS = [
  { name: "name", label: "Application name people recognize", required: true, maxLength: 200, placeholder: "Finance ERP", section: "1. Identify the application" },
  {
    name: "id",
    label: "Shared integration ID (optional)",
    maxLength: 36,
    placeholder: "Lowercase UUID supplied by the integration approval",
    advanced: true,
    hint: "Use the pre-approved UUID when HexShield and HexDNS were commissioned first. Leave blank to create a new local ID. This value cannot be changed or reused.",
    validate: (value) => !value || /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value)
      ? ""
      : "Enter the exact lowercase UUIDv4 from the integration approval.",
  },
  {
    name: "fqdn",
    label: "Protected application address",
    required: true,
    maxLength: 253,
    placeholder: "erp.campus.internal",
    hint: "This is the address users open. HexDNS must resolve it to the protected VIP, never to the backend.",
    validate: fqdnValidation,
  },
  { name: "business_owner", label: "Business owner or department", required: true, maxLength: 200, placeholder: "Finance" },
  { name: "technical_owner", label: "Support owner or team", required: true, maxLength: 200, placeholder: "ERP Team" },
  {
    name: "criticality",
    label: "Criticality",
    type: "select",
    required: true,
    options: ["low", "medium", "high", "critical"],
  },
  {
    name: "tls_mode",
    label: "How should the gateway protect traffic to the backend?",
    type: "select",
    required: true,
    options: ["edge_tls", "reencrypt", "mtls"],
    section: "2. Choose connection protection",
    hint: "Re-encrypt is the normal HTTPS choice. Mutual TLS is strongest when the backend supports client certificates. Edge TLS permits reviewed HTTP backends only.",
  },
  {
    name: "vip_address",
    label: "Protected VIP address",
    maxLength: 45,
    placeholder: "10.40.61.10",
    section: "3. Set the address users reach",
    hint: "HexDNS publishes this address. Leave it blank only while preparing a draft.",
    validate: (value) => value && !isIpAddress(value) ? "Enter a valid IPv4 or IPv6 address." : "",
  },
  {
    name: "listener_protocol",
    label: "Frontend listener protocol",
    required: true,
    maxLength: 3,
    value: "tcp",
    readOnly: true,
    advanced: true,
    hint: "TCP is the supported gateway firewall listener protocol.",
    validate: (value) => value === "tcp" ? "" : "Frontend listener protocol must be tcp.",
  },
  {
    name: "listener_port",
    label: "Port users open",
    type: "number",
    required: true,
    min: 1,
    max: 65535,
    value: "443",
    hint: "The tunnel firewall permits only this destination port for the application VIP.",
  },
  { name: "backend_name", label: "Private server name", required: true, placeholder: "erp01", maxLength: 100, section: "4. Enter the private backend" },
  {
    name: "backend_host",
    label: "Private backend IP or hostname",
    required: true,
    maxLength: 253,
    placeholder: "10.20.40.21",
    validate: (value) => {
      if (/^[0-9.]+$/.test(value) && !isIpv4(value)) return "Enter a valid IPv4 address.";
      if (value.includes(":") && !isIpAddress(value)) return "Enter a valid IPv6 address.";
      return /^[A-Za-z0-9._:-]+$/.test(value) ? "" : "Enter a valid backend IP address or hostname.";
    },
  },
  { name: "backend_port", label: "Private backend port", type: "number", required: true, min: 1, max: 65535, value: "443" },
  {
    name: "backend_protocol",
    label: "Private backend protocol",
    type: "select",
    required: true,
    options: ["https", "http"],
    validate: (value, formData) => {
      const tlsMode = stringValue(formData, "tls_mode");
      return ["reencrypt", "mtls"].includes(tlsMode) && value !== "https"
        ? "Re-encrypt and mTLS modes require an HTTPS backend."
        : "";
    },
  },
  { name: "health_check_path", label: "Health-check path", required: true, maxLength: 500, value: "/health", placeholder: "/health", advanced: true, validate: (value) => value.startsWith("/") ? "" : "Health-check path must start with /." },
  { name: "certificate_profile", label: "Certificate profile", required: true, maxLength: 100, value: "server_tls", placeholder: "server_tls", advanced: true },
  {
    name: "logging_profile",
    label: "Activity detail to retain",
    type: "select",
    required: true,
    options: ["minimal", "standard", "full"],
    section: "5. Choose monitoring",
  },
];

const DEVICE_FIELDS = [
  { name: "external_id", label: "Computer inventory ID", required: true, maxLength: 128, placeholder: "asset-fin-lap-014", section: "1. Identify the computer", hint: "Use the stable asset ID from your inventory system. It must not be reused for another computer." },
  { name: "hostname", label: "Computer name (hostname)", required: true, maxLength: 253, placeholder: "FIN-LAP-014", hint: "Enter the name shown in the operating system or device inventory." },
  { name: "serial_number", label: "Hardware serial number (optional)", maxLength: 128, placeholder: "ABC123456" },
  { name: "owner_identity_id", label: "Owner identity record ID (optional)", maxLength: 36, placeholder: "Identity UUID", validate: uuidValidation, advanced: true, hint: "Copy the record ID from People only when this computer has one assigned owner." },
  { name: "device_group", label: "Computer group", required: true, maxLength: 100, placeholder: "Managed-Laptops", hint: "Use a simple shared group such as Managed-Laptops or Finance-Computers." },
  { name: "certificate_serial", label: "Approved certificate serial", required: true, maxLength: 128, placeholder: "42A991", section: "2. Attach the approved certificate", hint: "Copy the hexadecimal serial from the certificate issued for this computer. Registration does not create a certificate.", validate: (value) => /^[A-Fa-f0-9:-]+$/.test(value) ? "" : "Use the hexadecimal certificate serial." },
  { name: "certificate_not_before", label: "Certificate starts", type: "datetime-local", required: true, validate: timestampValidation, hint: "Copy the exact start time from the issued certificate." },
  { name: "certificate_not_after", label: "Certificate expires", type: "datetime-local", required: true, validate: endAfter("certificate_not_before", "Certificate expiry must be later than its valid-from time."), hint: "Copy the exact expiry time from the issued certificate." },
  {
    name: "posture_state",
    label: "Current safety-check state",
    type: "select",
    required: true,
    options: ["unknown", "compliant", "noncompliant"],
    value: "unknown",
    section: "3. Choose the safe starting state",
    hint: "Choose Unknown until the client has reported a verified posture check.",
  },
  {
    name: "status",
    label: "Initial access state",
    type: "select",
    required: true,
    options: ["quarantined", "active", "retired"],
    value: "quarantined",
    hint: "Quarantined is the safe default. Activate only after identity, certificate, and posture checks are complete.",
  },
];

const IDENTITY_FIELDS = [
  { name: "username", label: "Username", required: true, maxLength: 128, placeholder: "finance.user", validate: (value) => /^[A-Za-z0-9._@-]+$/.test(value) ? "" : "Use letters, numbers, dots, underscores, @, or hyphens." },
  { name: "display_name", label: "Display name", required: true, maxLength: 200, placeholder: "Finance User" },
  {
    name: "kind",
    label: "Identity kind",
    type: "select",
    required: true,
    options: ["user", "service"],
  },
  { name: "department", label: "Department", required: true, maxLength: 160, placeholder: "Finance" },
  {
    name: "groups",
    label: "Identity groups",
    required: true,
    maxLength: 20_000,
    wide: true,
    placeholder: "Finance, ERP-Users",
    hint: "The identity source remains authoritative; this creates the local access mapping.",
    validate: listValidation(100, 100),
  },
  {
    name: "roles",
    label: "Administrative roles",
    wide: true,
    maxLength: 2_000,
    placeholder: "operator, auditor",
    hint: "Known roles: admin, security_admin, network_admin, app_admin, operator, auditor. Leave empty for no portal role.",
    validate: listValidation(20, 50, { normalize: normalizedRoles, allowed: KNOWN_ROLES }),
  },
  {
    name: "password",
    label: "Initial local password",
    type: "password",
    minLength: 15,
    maxLength: 256,
    autocomplete: "new-password",
    wide: true,
    hint: "Optional for directory-backed mappings. Local interactive identities require at least 15 characters and must change it through the approved process.",
    validate: (value) => value.length >= 15 ? "" : "Local passwords must contain at least 15 characters.",
  },
  {
    name: "provision_totp",
    label: "Generate a one-time Google Authenticator QR code",
    type: "checkbox",
    checked: true,
    wide: true,
  },
];

export const ACCESS_RULE_TEMPLATES = Object.freeze({
  standard: {
    label: "Standard employee access",
    summary: "Any signed-in user on the compliant computers you choose; MFA; one-hour session.",
    values: {
      effect: "allow",
      principal_mode: "ANY_AUTHENTICATED_ON_DEVICE",
      allowed_identity_ids: "",
      allowed_user_groups: "",
      allowed_device_ids: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "compliant",
      session_ttl_seconds: "3600",
      require_mfa: true,
      priority: "100",
    },
  },
  team: {
    label: "A team on managed computers",
    summary: "Members of one or more named groups on compliant managed computers; MFA; one-hour session.",
    values: {
      effect: "allow",
      principal_mode: "SELECTED_GROUPS",
      allowed_identity_ids: "",
      allowed_device_ids: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "compliant",
      session_ttl_seconds: "3600",
      require_mfa: true,
      priority: "200",
    },
  },
  named_people: {
    label: "Specific people on selected computers",
    summary: "Only the people and computers selected below; MFA; one-hour session.",
    values: {
      effect: "allow",
      principal_mode: "SELECTED_IDENTITIES",
      allowed_user_groups: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "compliant",
      session_ttl_seconds: "3600",
      require_mfa: true,
      priority: "300",
    },
  },
  contractor: {
    label: "Short contractor session",
    summary: "A named contractor on selected computers; MFA; fifteen-minute session.",
    values: {
      effect: "allow",
      principal_mode: "SELECTED_IDENTITIES",
      allowed_user_groups: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "compliant",
      session_ttl_seconds: "900",
      require_mfa: true,
      priority: "400",
    },
  },
  block_people: {
    label: "Block selected people",
    summary: "Block the people you select on every computer in the chosen VPN connection zone.",
    values: {
      effect: "deny",
      principal_mode: "SELECTED_IDENTITIES",
      allowed_identity_ids: "",
      allowed_user_groups: "",
      allowed_device_ids: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "",
      session_ttl_seconds: "3600",
      require_mfa: false,
      priority: "1000",
    },
  },
  block_team: {
    label: "Block a team",
    summary: "Block members of the teams you select on every computer in the chosen VPN connection zone.",
    values: {
      effect: "deny",
      principal_mode: "SELECTED_GROUPS",
      allowed_identity_ids: "",
      allowed_user_groups: "",
      allowed_device_ids: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "",
      session_ttl_seconds: "3600",
      require_mfa: false,
      priority: "1000",
    },
  },
  block_computers: {
    label: "Block selected computers",
    summary: "Block every signed-in user on the computers or computer groups you select in the chosen VPN connection zone.",
    values: {
      effect: "deny",
      principal_mode: "ANY_AUTHENTICATED_ON_DEVICE",
      allowed_identity_ids: "",
      allowed_user_groups: "",
      allowed_device_ids: "",
      allowed_device_groups: "",
      allowed_source_zones: "",
      required_posture: "",
      session_ttl_seconds: "3600",
      require_mfa: false,
      priority: "1000",
    },
  },
});

export function accessRuleTemplateValues(template, current = {}) {
  const knownTemplate = Object.hasOwn(ACCESS_RULE_TEMPLATES, template);
  const selected = knownTemplate ? ACCESS_RULE_TEMPLATES[template] : ACCESS_RULE_TEMPLATES.standard;
  return { ...current, ...selected.values, rule_template: knownTemplate ? template : "standard" };
}

const POLICY_FIELDS = [
  {
    name: "rule_template",
    label: "Start with a common rule",
    type: "select",
    required: true,
    value: "standard",
    wide: true,
    section: "1. Choose a starting point",
    hint: "This fills safe, common defaults. You can review every choice before saving.",
    options: Object.entries(ACCESS_RULE_TEMPLATES).map(([value, template]) => ({ value, label: template.label })),
  },
  {
    name: "application_id",
    label: "Application",
    required: true,
    maxLength: 36,
    placeholder: "Choose a registered application",
    section: "2. Choose the application",
    hint: "The portal shows application names when it can load the registry. The record ID remains available as a fallback.",
    validate: uuidValidation,
  },
  { name: "name", label: "Rule name", required: true, maxLength: 150, placeholder: "Finance team can use ERP", section: "2. Choose the application" },
  { name: "description", label: "What this rule is for", required: true, maxLength: 1000, wide: true, placeholder: "Allows the Finance team to use ERP from managed computers." },
  {
    name: "effect",
    label: "Should matching access be allowed or blocked?",
    type: "select",
    required: true,
    value: "allow",
    options: [
      { value: "allow", label: "Allow access" },
      { value: "deny", label: "Block access" },
    ],
    section: "3. Choose who and which computers",
  },
  {
    name: "principal_mode",
    label: "Who may use the application?",
    type: "select",
    required: true,
    value: "ANY_AUTHENTICATED_ON_DEVICE",
    options: [
      { value: "ANY_AUTHENTICATED_ON_DEVICE", label: "Any signed-in user on an approved computer" },
      { value: "SELECTED_IDENTITIES", label: "Only selected people" },
      { value: "SELECTED_GROUPS", label: "Only selected user groups" },
      { value: "SELECTED_IDENTITIES_OR_GROUPS", label: "Selected people or user groups" },
    ],
  },
  {
    name: "allowed_identity_ids",
    label: "People",
    maxLength: 40_000,
    wide: true,
    placeholder: "Choose people, or enter identity record IDs separated by commas",
    hint: "Used only when the choice above mentions selected people.",
    validateEmpty: true,
    validate: identitySelectorValidation("identities"),
  },
  {
    name: "allowed_user_groups",
    label: "User groups or teams",
    maxLength: 40_000,
    wide: true,
    placeholder: "Finance, ERP-Admins",
    hint: "Use the exact group names supplied by your identity system.",
    validateEmpty: true,
    validate: identitySelectorValidation("groups"),
  },
  {
    name: "allowed_device_ids",
    label: "Specific computers",
    maxLength: 40_000,
    wide: true,
    placeholder: "Choose computers, or enter computer record IDs separated by commas",
    hint: "Choose individual computers, a computer group below, or both.",
    validateEmpty: true,
    validate: exactDeviceValidation,
  },
  {
    name: "allowed_device_groups",
    label: "Computer groups",
    maxLength: 40_000,
    wide: true,
    placeholder: "Managed-Laptops",
    value: "",
    hint: "Choose a group already used by registered computers. The portal offers known groups when they are available.",
    validateEmpty: true,
    validate: deviceGroupValidation,
  },
  {
    name: "required_posture",
    label: "Computer health requirement",
    type: "select",
    value: "compliant",
    options: [
      { value: "compliant", label: "Require a healthy, compliant computer" },
      { value: "unknown", label: "Allow computers whose health is unknown" },
      { value: "noncompliant", label: "Only non-compliant computers (testing only)" },
    ],
    section: "4. Add safety checks",
  },
  { name: "require_mfa", label: "Require a fresh verification code (recommended)", type: "checkbox", checked: true },
  {
    name: "session_ttl_seconds",
    label: "How long should access last?",
    type: "select",
    required: true,
    value: "3600",
    allowCustomOption: true,
    options: [
      { value: "900", label: "15 minutes" },
      { value: "3600", label: "1 hour" },
      { value: "14400", label: "4 hours" },
      { value: "28800", label: "8 hours" },
      { value: "86400", label: "24 hours (maximum)" },
    ],
    validate: (value) => Number.isInteger(Number(value)) && Number(value) >= 60 && Number(value) <= 86400
      ? ""
      : "Choose a duration from 1 minute to 24 hours.",
  },
  { name: "enabled", label: "Turn this rule on after it is saved", type: "checkbox" },
  { name: "priority", label: "Rule priority", type: "number", required: true, min: 0, max: 10000, value: "100", advanced: true, section: "Advanced controls", hint: "Higher numbers are considered first among rules with the same action. Any matching block rule overrides every allow rule regardless of priority." },
  {
    name: "allowed_source_zones",
    label: "VPN connection zone",
    required: true,
    maxLength: 20_000,
    wide: true,
    advanced: true,
    placeholder: "For example: managed_clients or demo-tunnel",
    value: "",
    hint: "Most administrators receive this exact name from the deployment team. Use managed_clients for the two-node production guide or demo-tunnel for the packaged local demo. A similar-looking name will not match.",
    validate: listValidation(100, 100),
  },
  {
    name: "change_request_id",
    label: "Approved change record",
    maxLength: 36,
    wide: true,
    placeholder: "required for a published or suspended application",
    hint: "Required for changes to a live application. Copy the record ID from Approvals.",
    advanced: true,
    validate: (value) => value ? uuidValidation(value) : "",
  },
];

const CHANGE_FIELDS = [
  { name: "title", label: "What are you changing?", required: true, maxLength: 200, wide: true, placeholder: "Publish ERP through Secure Transmission", section: "1. Explain the change" },
  { name: "description", label: "Why is this needed and who is affected?", required: true, maxLength: 2000, wide: true, type: "textarea", placeholder: "Describe the reason, expected result, affected users, and risk in plain language." },
  {
    name: "resource_type",
    label: "What kind of item is changing?",
    type: "select",
    required: true,
    options: ["application", "device", "identity", "policy", "configuration"],
    section: "2. Choose the affected record",
  },
  {
    name: "resource_id",
    label: "Affected record ID",
    maxLength: 36,
    placeholder: "Optional only when creating a new item",
    hint: "Choose the friendly record when it is available. A record ID is mandatory for application and access-rule changes.",
    validate: uuidValidation,
  },
  { name: "implementation_start", label: "Earliest approved start", type: "datetime-local", required: true, validate: timestampValidation, section: "3. Choose the approved window" },
  { name: "implementation_end", label: "Latest approved finish", type: "datetime-local", required: true, validate: endAfter("implementation_start", "The finish must be later than the start.") },
  {
    name: "rollback",
    label: "How will you undo the change if it fails?",
    type: "textarea",
    required: true,
    wide: true,
    section: "4. Plan recovery",
    placeholder: "Disable the application VIP\nRestore the previous DNS record\nRestore the last approved access rule",
    hint: "Enter one clear recovery step per line.",
    validate: (value) => splitList(value).length > 100 ? "Enter no more than 100 rollback steps." : "",
  },
  { name: "external_change_id", label: "Ticket or authoritative approval ID", required: true, maxLength: 100, placeholder: "CHG-2026-0042", section: "5. Attach independent approval evidence" },
  {
    name: "evidence_sha256",
    label: "Approval evidence fingerprint (SHA-256)",
    required: true,
    maxLength: 64,
    placeholder: "64-character lowercase digest",
    validate: sha256Validation,
    hint: "Copy the 64-character SHA-256 supplied by the independent change system or security team. This portal deliberately does not invent or replace external evidence.",
  },
  {
    name: "proposed_change",
    label: "Exact machine-readable implementation",
    type: "textarea",
    required: true,
    wide: true,
    section: "6. Review the exact machine change",
    placeholder: '{"expected_version":4,"status":"published"}',
    hint: "For a common application or access-rule action, choose the friendly record and let the portal draft this JSON. Review it before submitting. Exact binding prevents approval reuse for different settings.",
    validate: jsonObjectValidation,
  },
];

const ARTIFACT_FIELDS = [
  {
    name: "application_id",
    label: "Application with completed review",
    required: true,
    maxLength: 36,
    wide: true,
    placeholder: "Choose an application",
    hint: "Choose an approved, published, suspended, or retired application by friendly name. The server signs its current deterministic review, active, or disable bundle.",
    validate: uuidValidation,
  },
];

export function applicationProtectionStatus(application = {}) {
  const status = typeof application.status === "string"
    ? application.status.trim().toLowerCase()
    : "";
  const hasVip = typeof application.vip_address === "string"
    && application.vip_address.trim().length > 0;

  if (status === "published") {
    return {
      title: "Publication does not confirm protection",
      summary: "This application is published in the control plane. Publication alone does not block direct backend or LAN access.",
      guidance: "Enforcement requires an active VPN gateway, an applied access rule, protected DNS and VIP routing, and network or backend rules that deny every direct bypass.",
    };
  }

  if (status === "approved" && !hasVip) {
    return {
      title: "Not enforced",
      summary: "This approved catalog record has no frontend VIP and is not published, so it does not enforce access.",
      guidance: "Assign a separate protected VIP, add an access rule, complete controlled publication, and block direct LAN access to the backend.",
    };
  }

  const state = status ? status.replaceAll("_", " ") : "not published";
  return {
    title: "Not enforced",
    summary: `This application is ${state}, not published. Its catalog record does not enforce access or block direct backend connections.`,
    guidance: "Add an access rule, assign a protected VIP, complete controlled publication, and add network-side rules that prevent direct LAN bypass.",
  };
}

export function applicationPolicyDraftValues(application = {}) {
  const metadata = application.metadata && typeof application.metadata === "object"
    ? application.metadata
    : {};
  const userGroups = Array.isArray(metadata.allowed_user_groups)
    ? uniqueList(metadata.allowed_user_groups.join(","))
    : [];
  const deviceGroups = Array.isArray(metadata.allowed_device_groups)
    ? uniqueList(metadata.allowed_device_groups.join(","))
    : [];
  const sourceZones = Array.isArray(metadata.allowed_source_zones)
    ? uniqueList(metadata.allowed_source_zones.join(","))
    : [];
  const applicationName = String(application.name ?? "Application").trim().slice(0, 120) || "Application";
  const fqdn = String(application.fqdn ?? "").trim().slice(0, 253);

  return {
    application_id: String(application.id ?? "").trim(),
    name: `${applicationName} access`.slice(0, 150),
    description: `Controls access to ${fqdn || applicationName}.`,
    effect: "allow",
    priority: "100",
    principal_mode: userGroups.length > 0 ? "SELECTED_GROUPS" : "ANY_AUTHENTICATED_ON_DEVICE",
    allowed_identity_ids: "",
    allowed_user_groups: userGroups.join(", "),
    allowed_device_ids: "",
    allowed_device_groups: deviceGroups.join(", "),
    allowed_source_zones: sourceZones.join(", "),
    required_posture: "compliant",
    session_ttl_seconds: "3600",
    require_mfa: true,
    enabled: false,
    change_request_id: "",
  };
}

export function applicationFormValues(application = {}) {
  const backend = Array.isArray(application.backends) && application.backends.length === 1
    ? application.backends[0]
    : {};
  return {
    id: application.id ?? "",
    name: application.name ?? "",
    fqdn: application.fqdn ?? "",
    business_owner: application.business_owner ?? "",
    technical_owner: application.technical_owner ?? "",
    criticality: application.criticality ?? "",
    tls_mode: application.tls_mode ?? "",
    vip_address: application.vip_address ?? "",
    listener_protocol: application.listener_protocol ?? "tcp",
    listener_port: application.listener_port ?? 443,
    backend_name: backend?.name ?? "",
    backend_host: backend?.host ?? "",
    backend_port: backend?.port ?? 443,
    backend_protocol: backend?.protocol ?? "",
    health_check_path: backend?.health_check_path ?? "/health",
    certificate_profile: application.certificate_profile ?? "server_tls",
    logging_profile: application.logging_profile ?? "",
  };
}

function applicationPayload(formData, status = "draft", metadata = {}) {
  const integrationId = stringValue(formData, "id");
  return {
    ...(integrationId ? { id: integrationId } : {}),
    name: stringValue(formData, "name"),
    fqdn: stringValue(formData, "fqdn").toLowerCase(),
    business_owner: stringValue(formData, "business_owner"),
    technical_owner: stringValue(formData, "technical_owner"),
    criticality: stringValue(formData, "criticality"),
    status,
    vip_address: stringValue(formData, "vip_address") || null,
    listener_protocol: stringValue(formData, "listener_protocol") || "tcp",
    listener_port: numberValue(formData, "listener_port", 443),
    backends: [{
      name: stringValue(formData, "backend_name"),
      host: stringValue(formData, "backend_host"),
      port: numberValue(formData, "backend_port", 443),
      protocol: stringValue(formData, "backend_protocol"),
      health_check_path: stringValue(formData, "health_check_path"),
    }],
    tls_mode: stringValue(formData, "tls_mode"),
    certificate_profile: stringValue(formData, "certificate_profile"),
    logging_profile: stringValue(formData, "logging_profile"),
    metadata,
  };
}

export const RESOURCE_CONFIG = Object.freeze({
  applications: {
    singular: "application",
    title: "Applications",
    eyebrow: "Application registry",
    description: "Application catalog and review record; registration does not enforce access.",
    createLabel: "Register application",
    createDescription: "This creates a catalog and review record only. It does not change routing, DNS, or firewall access; add the access rule before publication.",
    fields: APPLICATION_FIELDS,
    statuses: ["draft", "security_review", "network_review", "approved", "published", "suspended", "retired"],
    columns: [
      { label: "Application", kind: "primary", value: (item) => pick(item, "name", "display_name"), secondary: (item) => pick(item, "fqdn") },
      { label: "Owner", value: (item) => pick(item, "business_owner", "technical_owner", "owner") },
      { label: "Criticality", kind: "badge", value: (item) => pick(item, "criticality") },
      {
        label: "Listener",
        kind: "mono",
        value: (item) => `${String(pick(item, "listener_protocol", "listenerProtocol") ?? "tcp").toLowerCase()}/${pick(item, "listener_port", "listenerPort") ?? 443}`,
      },
      { label: "TLS mode", value: (item) => pick(item, "tls_mode", "tlsMode") },
      { label: "State", kind: "status", value: (item) => pick(item, "approval_state", "status", "state") },
    ],
    toPayload(formData) {
      return applicationPayload(formData);
    },
    toUpdatePayload(formData, application = {}) {
      const existingMetadata = application.metadata && typeof application.metadata === "object"
        ? application.metadata
        : {};
      const { id: _immutableId, ...payload } = applicationPayload(
        formData,
        application.status ?? "draft",
        existingMetadata,
      );
      return payload;
    },
  },
  devices: {
    singular: "device",
    title: "Computers",
    eyebrow: "Computer access",
    description: "Client inventory, certificate state, posture, and access lifecycle.",
    createLabel: "Register computer",
    createDescription: "Register an approved computer and its existing certificate. The computer starts quarantined by default; this form does not issue a key or certificate.",
    fields: DEVICE_FIELDS,
    statuses: ["active", "lost", "quarantined", "revoked", "retired"],
    columns: [
      { label: "Device", kind: "primary", value: (item) => pick(item, "hostname", "device_id", "id"), secondary: (item) => pick(item, "serial_number", "serialNumber") },
      { label: "Owner", value: (item) => pick(item, "owner", "owner_identity_id", "owner_user_id", "username") },
      { label: "Group", value: (item) => pick(item, "device_group", "group") },
      { label: "Posture", kind: "status", value: (item) => pick(item, "posture_state", "device_posture", "compliance_state") },
      { label: "State", kind: "status", value: (item) => pick(item, "status", "revocation_state", "state") },
      { label: "Last seen", kind: "datetime", value: (item) => pick(item, "last_seen_at", "last_seen", "lastSeen") },
    ],
    toPayload(formData) {
      return {
        external_id: stringValue(formData, "external_id"),
        hostname: stringValue(formData, "hostname"),
        serial_number: stringValue(formData, "serial_number") || null,
        owner_identity_id: stringValue(formData, "owner_identity_id") || null,
        device_group: stringValue(formData, "device_group"),
        certificate_serial: stringValue(formData, "certificate_serial"),
        certificate_status: "valid",
        certificate_not_before: timestampValue(formData, "certificate_not_before"),
        certificate_not_after: timestampValue(formData, "certificate_not_after"),
        certificate_revoked_at: null,
        posture_state: stringValue(formData, "posture_state"),
        status: stringValue(formData, "status"),
        attributes: {},
        last_seen_at: null,
      };
    },
    toUpdatePayload(formData) {
      return {
        external_id: stringValue(formData, "external_id"),
        hostname: stringValue(formData, "hostname"),
        serial_number: stringValue(formData, "serial_number") || null,
        owner_identity_id: stringValue(formData, "owner_identity_id") || null,
        device_group: stringValue(formData, "device_group"),
      };
    },
  },
  identities: {
    singular: "identity mapping",
    title: "Identities",
    eyebrow: "Identity governance",
    description: "Local identity mappings, groups, roles, MFA enrollment, and access state.",
    createLabel: "Add identity mapping",
    createDescription: "Create a local access mapping for an identity that exists in the approved campus directory.",
    fields: IDENTITY_FIELDS,
    statuses: ["active", "disabled", "locked", "pending"],
    columns: [
      { label: "Identity", kind: "primary", value: (item) => pick(item, "display_name", "displayName", "username"), secondary: (item) => pick(item, "username", "user_id", "id") },
      { label: "Kind", value: (item) => pick(item, "kind") },
      { label: "Groups", kind: "list", value: (item) => pick(item, "groups", "group_memberships", "roles") },
      { label: "Roles", kind: "list", value: (item) => pick(item, "roles") },
      { label: "State", kind: "status", value: (item) => pick(item, "status", "state") },
    ],
    toPayload(formData) {
      return {
        username: stringValue(formData, "username"),
        display_name: stringValue(formData, "display_name"),
        kind: stringValue(formData, "kind"),
        status: "active",
        groups: uniqueList(stringValue(formData, "groups")),
        roles: normalizedRoles(stringValue(formData, "roles")),
        attributes: { department: stringValue(formData, "department") },
        ...(stringValue(formData, "password") ? { password: stringValue(formData, "password") } : {}),
        provision_totp: formData.has("provision_totp")
          && stringValue(formData, "kind") === "user"
          && Boolean(stringValue(formData, "password")),
      };
    },
  },
  policies: {
    singular: "access rule",
    title: "Access rules",
    eyebrow: "Who can use what",
    description: "Choose an application, the people and registered computers that may use it, and the safety checks to require.",
    createLabel: "Add access rule",
    createDescription: "Start with a common rule, review its plain-language choices, then save it. Live applications still require an approved change record.",
    fields: POLICY_FIELDS,
    statuses: ["enabled", "disabled"],
    columns: [
      { label: "Rule", kind: "primary", value: (item) => pick(item, "name", "policy_id", "id"), secondary: (item) => pick(item, "application_fqdn", "application_id", "application") },
      { label: "Action", kind: "status", value: (item) => pick(item, "effect", "action", "decision") },
      { label: "Who", value: (item) => pick(item, "principal_mode") },
      { label: "People / teams", kind: "list", value: (item) => pick(item, "allowed_user_groups", "allowed_identity_ids", "user_groups") },
      { label: "Computers / groups", kind: "list", value: (item) => pick(item, "allowed_device_groups", "allowed_device_ids", "device_groups") },
      { label: "Verification", value: (item) => item.require_mfa ? "MFA required" : "Standard sign-in" },
      { label: "State", kind: "boolean", value: (item) => pick(item, "enabled") },
    ],
    toPayload(formData) {
      return {
        application_id: stringValue(formData, "application_id"),
        name: stringValue(formData, "name"),
        description: stringValue(formData, "description"),
        effect: stringValue(formData, "effect"),
        priority: numberValue(formData, "priority", 100),
        enabled: formData.has("enabled"),
        principal_mode: stringValue(formData, "principal_mode"),
        allowed_identity_ids: listValue(formData, "allowed_identity_ids"),
        allowed_user_groups: listValue(formData, "allowed_user_groups"),
        allowed_device_ids: listValue(formData, "allowed_device_ids"),
        allowed_device_groups: listValue(formData, "allowed_device_groups"),
        allowed_source_zones: listValue(formData, "allowed_source_zones"),
        required_posture: stringValue(formData, "required_posture") || null,
        require_mfa: formData.has("require_mfa"),
        session_ttl_seconds: numberValue(formData, "session_ttl_seconds", 3600),
        conditions: {},
        ...(stringValue(formData, "change_request_id")
          ? { change_request_id: stringValue(formData, "change_request_id") }
          : {}),
      };
    },
  },
  gateways: {
    singular: "gateway",
    title: "VPN gateways",
    eyebrow: "Gateway operations",
    description: "Physical endpoints, firewall-confirmed readiness, capacity, and drain state.",
    statuses: [],
    searchable: true,
    columns: [
      {
        label: "Gateway",
        kind: "primary",
        value: (item) => pick(item, "gateway_id"),
        secondary: (item) => {
          const endpoint = item.endpoint ?? {};
          return endpoint.host && endpoint.port
            ? `${String(endpoint.protocol ?? "").toUpperCase()} ${endpoint.host}:${endpoint.port}`
            : "Endpoint unavailable";
        },
      },
      { label: "Desired state", kind: "status", value: (item) => item.runtime?.desired_state ?? "unseen" },
      { label: "Reported state", kind: "status", value: (item) => item.runtime?.reported_state ?? "unknown" },
      { label: "Accepting", kind: "boolean", value: (item) => item.effective_accepting_new_sessions === true },
      {
        label: "Sessions",
        value: (item) => item.runtime
          ? `${item.runtime.active_sessions}/${item.runtime.maximum_sessions}`
          : "0/unknown",
      },
      { label: "Firewall generation", kind: "mono", value: (item) => item.runtime?.firewall_generation ?? 0 },
      { label: "Readiness lease", kind: "datetime", value: (item) => item.runtime?.lease_expires_at ?? null },
    ],
  },
  connections: {
    singular: "secure connection",
    title: "Secure connections",
    eyebrow: "Live VPN tunnels by gateway",
    description: "See each application-bound client session, its application, assigned gateway, protection evidence, lease, and current state.",
    statuses: ["active", "terminated", "expired"],
    searchable: false,
    columns: [
      { label: "Application", kind: "primary", value: (item) => connectionApplicationLabel(item), secondary: (item) => shortConnectionApplicationId(item.application_id) },
      { label: "Gateway", kind: "primary", value: (item) => pick(item, "gateway_id"), secondary: (item) => `Tunnel ${pick(item, "tunnel_ip") ?? "address pending"}` },
      { label: "Computer", kind: "mono", value: (item) => pick(item, "device_id") },
      { label: "Protection", value: (item) => item.transport?.pqc?.profile === "hybrid-pqc" ? "Verified hybrid PQC" : "Classical IKEv2 (PQC not active)" },
      { label: "Security profile", kind: "mono", value: (item) => item.transport?.security_profile_id ?? "Not reported" },
      { label: "Connected", kind: "datetime", value: (item) => pick(item, "started_at", "created_at") },
      { label: "Lease ends", kind: "datetime", value: (item) => pick(item, "lease_expires_at", "authorization_expires_at") },
      { label: "State", kind: "status", value: (item) => pick(item, "status") },
    ],
  },
  "change-requests": {
    singular: "change request",
    title: "Approvals",
    eyebrow: "Review changes before they go live",
    description: "See what will change, who approved it, when it can happen, and how it will be undone if needed.",
    createLabel: "Request approval",
    createDescription: "Describe the change in plain language. Advanced evidence and exact implementation data remain attached for auditing.",
    fields: CHANGE_FIELDS,
    statuses: ["draft", "submitted", "approved", "rejected", "applied", "rolled_back"],
    columns: [
      { label: "Change", kind: "primary", value: (item) => pick(item, "title", "name"), secondary: (item) => pick(item, "change_id", "id") },
      { label: "Requested by", kind: "primary", value: (item) => pick(item, "requested_by_display_name", "requested_by", "owner", "requestor"), secondary: (item) => item.requested_by_display_name ? item.requested_by : "" },
      { label: "Resource", value: (item) => pick(item, "resource_type") },
      { label: "Window", kind: "datetime", value: (item) => pick(item, "implementation_start", "implementation_window", "scheduled_at") },
      { label: "Review readiness", kind: "assessment", value: (item) => approvalReviewReadiness(item) },
      { label: "State", kind: "status", value: (item) => pick(item, "status", "state", "approval_state") },
    ],
    toPayload(formData) {
      return {
        title: stringValue(formData, "title"),
        description: stringValue(formData, "description"),
        resource_type: stringValue(formData, "resource_type"),
        resource_id: stringValue(formData, "resource_id") || null,
        external_change_id: stringValue(formData, "external_change_id"),
        evidence_sha256: stringValue(formData, "evidence_sha256").toLowerCase(),
        proposed_change: JSON.parse(stringValue(formData, "proposed_change")),
        rollback_plan: splitList(stringValue(formData, "rollback")).map((step) => ({ step })),
        implementation_start: timestampValue(formData, "implementation_start"),
        implementation_end: timestampValue(formData, "implementation_end"),
      };
    },
  },
  audit: {
    singular: "audit event",
    title: "Activity history",
    eyebrow: "Tamper-evident record",
    description: "See who signed in, changed access, approved a request, or was allowed or blocked, and verify that the history has not been altered.",
    statuses: [],
    columns: [
      { label: "Time", kind: "datetime", value: (item) => pick(item, "timestamp", "created_at", "occurred_at") },
      { label: "Actor", kind: "primary", value: (item) => auditActorLabel(item), secondary: (item) => auditActorContext(item) },
      { label: "Action", kind: "primary", value: (item) => friendlyAuditAction(pick(item, "action", "event_type")), secondary: (item) => pick(item, "action", "event_type") },
      { label: "Target", kind: "primary", value: (item) => friendlyAuditResource(pick(item, "resource_type", "resource")), secondary: (item) => pick(item, "resource_id", "target") },
      { label: "Result", kind: "assessment", value: (item) => auditOutcome(item) },
      { label: "Sequence", kind: "mono", value: (item) => pick(item, "sequence") },
    ],
  },
  artifacts: {
    singular: "artifact",
    title: "Configuration downloads",
    eyebrow: "Signed deployment files",
    description: "Generate and download the exact signed DNS, firewall, access-rule, and proxy configuration for an approved application.",
    createLabel: "Prepare download",
    createDescription: "Choose an approved application. The generated file is reviewable and still requires its approved change before deployment.",
    fields: ARTIFACT_FIELDS,
    statuses: [],
    searchable: false,
    columns: [
      { label: "Artifact", kind: "primary", value: (item) => pick(item, "name", "filename", "artifact_id", "id"), secondary: (item) => pick(item, "application_display_name", "application_id") },
      { label: "Type", value: (item) => pick(item, "type", "artifact_type") },
      { label: "Verification", kind: "assessment", value: (item) => artifactVerificationReadiness(item) },
      { label: "Signing key", kind: "mono", value: (item) => pick(item, "signing_key_id") },
      { label: "Generated", kind: "datetime", value: (item) => pick(item, "generated_at", "created_at", "updated_at") },
      { label: "SHA-256", kind: "mono", value: (item) => pick(item, "sha256") },
    ],
    toPayload(formData) {
      return {
        application_id: stringValue(formData, "application_id"),
      };
    },
  },
});

export function validateFormFields(fields, formData) {
  const errors = new Map();
  for (const field of fields) {
    const selectedValues = field.multiple && typeof formData.getAll === "function"
      ? formData.getAll(field.name).map((value) => String(value).trim()).filter(Boolean)
      : [];
    const value = field.type === "checkbox"
      ? formData.has(field.name)
      : field.multiple
        ? selectedValues.join(",") || stringValue(formData, field.name)
        : stringValue(formData, field.name);
    if (field.required && !value) {
      errors.set(field.name, `${field.label} is required.`);
      continue;
    }
    if (typeof value === "string" && field.minLength && value.length > 0 && value.length < field.minLength) {
      errors.set(field.name, `${field.label} must contain at least ${field.minLength} characters.`);
      continue;
    }
    if (typeof value === "string" && field.maxLength && value.length > field.maxLength) {
      errors.set(field.name, `${field.label} must not exceed ${field.maxLength} characters.`);
      continue;
    }
    if (value && field.type === "number") {
      const numeric = Number(value);
      if (!Number.isInteger(numeric) || (field.min !== undefined && numeric < field.min) || (field.max !== undefined && numeric > field.max)) {
        errors.set(field.name, `${field.label} must be a whole number from ${field.min} to ${field.max}.`);
        continue;
      }
    }
    const allowedOptions = field.type === "select"
      ? field.options.map((option) => typeof option === "object" ? String(option.value) : String(option))
      : [];
    const submittedOptions = field.multiple ? uniqueList(value) : [value];
    if (value && field.type === "select" && !field.allowCustomOption && submittedOptions.some((option) => !allowedOptions.includes(option))) {
      errors.set(field.name, `Select a valid ${field.label.toLowerCase()}.`);
      continue;
    }
    if ((value || field.validateEmpty) && field.validate) {
      const error = field.validate(value, formData);
      if (error) errors.set(field.name, error);
    }
  }
  return errors;
}
