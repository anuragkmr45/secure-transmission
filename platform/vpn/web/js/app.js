import {
  ApiClient,
  ApiError,
  applicationArtifactsPath,
  auditExportPath,
  auditVerificationPath,
  devicePostureFindingAcknowledgementPath,
  devicePostureFindingsPath,
  devicePostureReportsPath,
  endpointFor,
  itemPath,
  localAuditExportFilename,
  userFacingApiError,
} from "./api.js";
import { button, clear, element, setHidden } from "./dom.js";
import { createComputerManagementWorkspace } from "./demo-onboarding.js";
import { createPqcPresentation } from "./pqc.js";
import {
  RESOURCE_CONFIG,
  ROUTES,
  ACCESS_RULE_TEMPLATES,
  accessRuleTemplateValues,
  attachApprovalIdentityNames,
  attachAuditIdentityNames,
  attachConnectionApplicationNames,
  approvalReviewReadiness,
  artifactVerificationReadiness,
  applicationFormValues,
  applicationPolicyDraftValues,
  applicationProtectionStatus,
  buildReviewedChangeDraft,
  deviceSafetyAssessment,
  isArtifactEligibleApplication,
  reviewedChangeOptions,
  secureConnectionGroups,
  validateFormFields,
} from "./resources.js";
import {
  displayText,
  formatDateTime,
  humanize,
  initials,
  normalizeSession,
  parseRoute,
  pick,
  recordId,
  safeJson,
} from "./utils.js";
import { renderDashboard, renderIntegrationPage, renderResourcePage } from "./views.js";

const dom = {
  loginView: document.querySelector("#login-view"),
  skipLink: document.querySelector("#skip-link"),
  loginForm: document.querySelector("#login-form"),
  loginSubmit: document.querySelector("#login-submit"),
  loginError: document.querySelector("#login-error"),
  username: document.querySelector("#username"),
  password: document.querySelector("#password"),
  mfaCode: document.querySelector("#mfa-code"),
  appShell: document.querySelector("#app-shell"),
  content: document.querySelector("#main-content"),
  pageHeading: document.querySelector("#page-heading"),
  breadcrumb: document.querySelector("#breadcrumb"),
  navLinks: [...document.querySelectorAll("[data-route]")],
  navToggle: document.querySelector("#nav-toggle"),
  navScrim: document.querySelector("#nav-scrim"),
  sidebar: document.querySelector("#sidebar"),
  logout: document.querySelector("#logout-button"),
  userName: document.querySelector("#user-name"),
  userRole: document.querySelector("#user-role"),
  userInitials: document.querySelector("#user-initials"),
  footerClock: document.querySelector("#footer-clock"),
  announcement: document.querySelector("#announcement"),
  alertRegion: document.querySelector("#alert-region"),
  dialog: document.querySelector("#resource-dialog"),
  dialogForm: document.querySelector("#resource-form"),
  dialogTitle: document.querySelector("#dialog-title"),
  dialogEyebrow: document.querySelector("#dialog-eyebrow"),
  dialogDescription: document.querySelector("#dialog-description"),
  dialogFields: document.querySelector("#dialog-fields"),
  dialogError: document.querySelector("#dialog-error"),
  dialogSubmit: document.querySelector("#dialog-submit"),
  dialogCancel: document.querySelector("#dialog-cancel"),
  dialogClose: document.querySelector("#dialog-close"),
  help: document.querySelector("#help-button"),
  tutorial: document.querySelector("#tutorial-dialog"),
  tutorialClose: document.querySelector("#tutorial-close"),
  tutorialContent: document.querySelector("#tutorial-content"),
  tutorialProgress: document.querySelector("#tutorial-progress"),
  tutorialProgressText: document.querySelector("#tutorial-progress-text"),
  tutorialPrevious: document.querySelector("#tutorial-previous"),
  tutorialNext: document.querySelector("#tutorial-next"),
};

const routeNames = Object.keys(ROUTES);
if (/^#\/?demo-onboarding(?:[/?]|$)/u.test(window.location.hash)) {
  window.history.replaceState(null, "", "#/devices");
}
const state = {
  authenticated: false,
  user: null,
  route: parseRoute(window.location.hash, routeNames),
  loadSequence: 0,
  dashboard: { loading: false, data: null, error: null, loadId: 0 },
  integration: { loading: false, data: null, error: null, loadId: 0 },
  resources: new Map(),
  accessCheck: {
    busy: false,
    result: null,
    error: null,
    values: {
      identity_id: "",
      device_id: "",
      application_fqdn: "restricted-app.campus.internal",
      source_zone: "demo-tunnel",
      posture_state: "compliant",
      certificate_serial: "",
      mfa: true,
    },
  },
  demoDeviceAccess: {
    busy: false,
    result: null,
    error: null,
  },
  dialogResource: null,
  dialogMode: "create",
  dialogItem: null,
  dialogFieldsConfig: null,
  tutorialStep: 0,
};

const client = new ApiClient({
  onUnauthorized: () => expireSession(),
});
const computers = createComputerManagementWorkspace({
  client,
  notify,
  errorMessage,
  onViewDevice: (device) => openDetailDialog("devices", device),
  onRegisterDevice: () => openCreateDialog("devices"),
});
const pqcPresentation = createPqcPresentation();
pqcPresentation.mount("#login-pqc-badge");
pqcPresentation.mount("#topbar-pqc-badge");
pqcPresentation.startAutoRefresh();
const mobileNavigation = window.matchMedia("(max-width: 62rem)");
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const TUTORIAL_STEPS = Object.freeze([
  {
    title: "How protection works",
    summary: "Secure Transmission uses four checks together: a signed-in person, a registered computer, an application, and an access rule.",
    bullets: [
      "Anything not explicitly allowed remains blocked.",
      "Registration records intent; the VPN gateway, protected DNS/VIP, and network firewall provide enforcement.",
      "Every administrative change and access decision is recorded in Activity history.",
    ],
    route: "dashboard",
    action: "Open dashboard",
  },
  {
    title: "1. Register computers",
    summary: "Collect or enter each physical computer, review its fingerprint, then issue that computer's one-time client setup.",
    bullets: [
      "Use the collector for reliable hostname, address, and physical adapter details.",
      "Quarantine a computer if its fingerprint changes unexpectedly; mark it lost or revoke it when custody is uncertain.",
      "A computer record alone grants no application access.",
    ],
    route: "devices",
    action: "Open Computers",
  },
  {
    title: "2. Register applications",
    summary: "Add the friendly name, protected DNS name and VIP, and the private backend that only the gateway or HexShield can reach.",
    bullets: [
      "Users receive the protected VIP, never the backend address.",
      "Choose re-encryption or mutual TLS when the backend supports HTTPS.",
      "Publishing is safe only after direct LAN-to-backend access is blocked.",
    ],
    route: "applications",
    action: "Open Applications",
  },
  {
    title: "3. Add access rules",
    summary: "Start with a common rule, choose an application, then select people, teams, computers, and safety checks in plain language.",
    bullets: [
      "Require compliant computers and fresh MFA for normal access.",
      "Use the short contractor template for temporary access.",
      "Enter the exact VPN connection zone from the deployment, then test the decision before publishing; priority stays under Advanced controls.",
    ],
    route: "policies",
    action: "Open Access rules",
  },
  {
    title: "4. Monitor gateways and tunnels",
    summary: "VPN gateways shows readiness and capacity. Secure connections shows each client tunnel, assigned gateway, lease, and verified protection profile.",
    bullets: [
      "Drain a gateway before maintenance so new clients use another endpoint.",
      "Classical IKEv2 is labeled honestly; hybrid PQC is shown only when verified negotiation evidence exists.",
      "If a physical network disappears, the client fails closed, clears the session, and requires sign-in before reconnecting.",
    ],
    route: "connections",
    action: "Open Secure connections",
  },
  {
    title: "5. Review an approval",
    summary: "Approvals keep the plain-language reason, external evidence, exact change, implementation window, and rollback plan together.",
    bullets: [
      "A different named administrator must compare the request with the authoritative ticket and evidence fingerprint.",
      "Approving a request does not apply it; the server checks the exact current version and open window again during execution.",
      "Reject a request when any review-readiness item is missing or does not match.",
    ],
    route: "change-requests",
    action: "Open Approvals",
  },
  {
    title: "6. Verify a configuration download",
    summary: "A signed JSON download carries DNS, firewall, proxy, and access-rule intent for one approved application.",
    bullets: [
      "Downloading is not verification or deployment. Keep the JSON unchanged and verify it with the independently pinned public key.",
      "The reference verifier checks signature, digest, key ID, application, deadline, and replay-protected generation state.",
      "Apply only an active artifact through an approved target-side transaction, then test both allowed access and direct-backend denial.",
    ],
    route: "artifacts",
    action: "Open Configuration downloads",
  },
  {
    title: "7. Confirm HexDNS and key readiness",
    summary: "HexDNS should resolve the administrator portal and protected application names, while the integration page reports only trusted status and key-lifecycle metadata.",
    bullets: [
      "Keep HexDNS authoritative for the portal and protected application names; do not serve those names from the VPN server or a client hosts file.",
      "Raw seeds, entropy, private keys, tokens, passwords, and OTPs must never enter the control plane.",
      "Treat key rotation and hybrid-PQC labels as unavailable until the commissioned source contract and independently verified capability evidence are active.",
    ],
    route: "integrations",
    action: "Open HexDNS and key readiness",
  },
  {
    title: "8. Review activity evidence",
    summary: "Activity history shows the named actor, source, plain-language action, target, outcome, and safe failure reason.",
    bullets: [
      "Verify the tamper-evident chain after a demonstration, an important change, or an incident.",
      "Use the request or correlation reference to join a failure with protected service logs; do not paste secrets into review notes.",
      "Preserve and escalate any integrity failure instead of trying to repair or delete history.",
    ],
    route: "audit",
    action: "Open Activity history",
  },
]);

const TUTORIAL_ROUTE_STEPS = Object.freeze({
  ...Object.fromEntries(TUTORIAL_STEPS.map((step, index) => [step.route, index])),
  identities: 3,
  gateways: 4,
});

function tutorialStepForRoute(route) {
  return TUTORIAL_ROUTE_STEPS[route] ?? 0;
}

function paintTutorial() {
  const step = TUTORIAL_STEPS[state.tutorialStep];
  dom.tutorialProgress.value = state.tutorialStep + 1;
  dom.tutorialProgress.max = TUTORIAL_STEPS.length;
  dom.tutorialProgressText.textContent = `Step ${state.tutorialStep + 1} of ${TUTORIAL_STEPS.length}`;
  dom.tutorialPrevious.disabled = state.tutorialStep === 0;
  dom.tutorialNext.textContent = state.tutorialStep === TUTORIAL_STEPS.length - 1 ? "Finish" : "Next";
  const routeButton = button(step.action, {
    className: "button button--secondary",
    on: {
      click: () => {
        closeTutorial();
        window.location.hash = `#/${step.route}`;
      },
    },
  });
  dom.tutorialContent.replaceChildren(
    element("h3", { text: step.title, tabIndex: -1 }),
    element("p", { className: "tutorial-content__summary", text: step.summary }),
    element("ul", {}, step.bullets.map((item) => element("li", { text: item }))),
    routeButton,
  );
  window.setTimeout(() => dom.tutorialContent.querySelector("h3")?.focus({ preventScroll: true }), 0);
}

function openTutorial(step = 0) {
  state.tutorialStep = Math.min(Math.max(0, step), TUTORIAL_STEPS.length - 1);
  paintTutorial();
  if (typeof dom.tutorial.showModal === "function") dom.tutorial.showModal();
  else dom.tutorial.setAttribute("open", "");
}

function closeTutorial() {
  if (!dom.tutorial.open) return;
  if (typeof dom.tutorial.close === "function") dom.tutorial.close();
  else dom.tutorial.removeAttribute("open");
}

function resourceState(resource) {
  if (!state.resources.has(resource)) {
    state.resources.set(resource, {
      loading: false,
      error: null,
      collection: { items: [], total: 0, page: 1, page_size: 25 },
      filters: { search: "", status: "", page: 1, page_size: 25 },
      scopeOptions: [],
      scopeOptionsComplete: false,
      scopeOptionsError: null,
      approvedChanges: [],
      approvedChangesComplete: false,
      loadId: 0,
    });
  }
  return state.resources.get(resource);
}

function announce(message) {
  dom.announcement.textContent = "";
  window.setTimeout(() => {
    dom.announcement.textContent = String(message);
  }, 20);
}

function notify(message, type = "success") {
  const close = element("button", {
    type: "button",
    className: "toast__close",
    text: "x",
    attributes: { "aria-label": "Dismiss notification" },
  });
  const toast = element(
    "div",
    { className: `toast${type === "danger" ? " toast--danger" : ""}`, role: type === "danger" ? "alert" : "status" },
    element("span", { className: `status-dot${type === "danger" ? " status-dot--neutral" : ""}`, attributes: { "aria-hidden": "true" } }),
    element("span", { text: message }),
    close,
  );
  close.addEventListener("click", () => toast.remove());
  dom.alertRegion.append(toast);
  window.setTimeout(() => toast.remove(), 7000);
}

function errorMessage(error) {
  return userFacingApiError(error);
}

function setLoginError(message = "") {
  dom.loginError.textContent = message;
  setHidden(dom.loginError, !message);
}

function setLoginBusy(busy) {
  dom.loginSubmit.disabled = busy;
  dom.username.disabled = busy;
  dom.password.disabled = busy;
  dom.mfaCode.disabled = busy;
  dom.loginSubmit.querySelector("span").textContent = busy ? "Signing in..." : "Sign in securely";
  dom.loginForm.setAttribute("aria-busy", String(busy));
}

function clearLoginFieldErrors() {
  for (const name of ["username", "password", "mfa-code"]) {
    const input = document.querySelector(`#${name}`);
    const error = document.querySelector(`#${name}-error`);
    input.removeAttribute("aria-invalid");
    input.removeAttribute("aria-errormessage");
    error.textContent = "";
    error.hidden = true;
  }
}

function setLoginFieldError(input, message) {
  const error = document.querySelector(`#${input.id}-error`);
  input.setAttribute("aria-invalid", "true");
  input.setAttribute("aria-errormessage", error.id);
  error.textContent = message;
  error.hidden = false;
}

function validateLogin() {
  clearLoginFieldErrors();
  let firstInvalid = null;
  if (!dom.username.value.trim()) {
    setLoginFieldError(dom.username, "Username is required.");
    firstInvalid ??= dom.username;
  }
  if (!dom.password.value) {
    setLoginFieldError(dom.password, "Password is required.");
    firstInvalid ??= dom.password;
  }
  const code = dom.mfaCode.value.trim();
  if (code && !/^\d{6}$/.test(code)) {
    setLoginFieldError(dom.mfaCode, "Enter a 6-digit verification code.");
    firstInvalid ??= dom.mfaCode;
  }
  firstInvalid?.focus();
  return !firstInvalid;
}

function updateUserSummary(user) {
  dom.userName.textContent = user.name;
  dom.userRole.textContent = user.role;
  dom.userInitials.textContent = initials(user.name);
}

function showAuthenticated(sessionPayload) {
  state.authenticated = true;
  state.user = normalizeSession(sessionPayload);
  updateUserSummary(state.user);
  dom.loginView.hidden = true;
  dom.appShell.hidden = false;
  dom.skipLink.href = "#main-content";
  setLoginError();
  renderCurrentRoute({ refresh: true });
}

function showUnauthenticated(message = "") {
  state.authenticated = false;
  state.user = null;
  state.loadSequence += 1;
  computers.hide();
  dom.appShell.hidden = true;
  dom.loginView.hidden = false;
  dom.skipLink.href = "#login-content";
  closeNavigation();
  closeDialog();
  setLoginBusy(false);
  setLoginError(message);
  window.setTimeout(() => dom.username.focus(), 0);
}

function expireSession() {
  if (!state.authenticated) return;
  client.setCsrfToken("");
  showUnauthenticated("Your session ended. Sign in again to continue.");
  announce("Session ended. Sign in again.");
}

function openNavigation() {
  dom.sidebar.dataset.open = "true";
  dom.sidebar.inert = false;
  dom.sidebar.removeAttribute("aria-hidden");
  dom.navScrim.hidden = false;
  dom.navToggle.setAttribute("aria-expanded", "true");
  dom.navToggle.setAttribute("aria-label", "Close navigation");
}

function closeNavigation() {
  delete dom.sidebar.dataset.open;
  dom.navScrim.hidden = true;
  dom.navToggle.setAttribute("aria-expanded", "false");
  dom.navToggle.setAttribute("aria-label", "Open navigation");
  syncNavigationAccessibility();
}

function syncNavigationAccessibility() {
  const hiddenOnMobile = mobileNavigation.matches && dom.sidebar.dataset.open !== "true";
  dom.sidebar.inert = hiddenOnMobile;
  if (hiddenOnMobile) dom.sidebar.setAttribute("aria-hidden", "true");
  else dom.sidebar.removeAttribute("aria-hidden");
}

function updateRouteChrome() {
  const route = ROUTES[state.route];
  dom.pageHeading.textContent = route.title;
  dom.breadcrumb.textContent = route.eyebrow;
  document.title = `${route.title} - Secure Transmission`;
  for (const link of dom.navLinks) {
    if (link.dataset.route === state.route) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  closeNavigation();
}

function resourceCallbacks(resource) {
  const current = resourceState(resource);
  return {
    onRefresh: () => loadResource(resource, true),
    onCreate: () => openCreateDialog(resource),
    onView: (item) => openDetailDialog(resource, item),
    onDownload: (item) => downloadArtifact(item),
    onVerify: (control) => verifyAuditIntegrity(control),
    onExport: (control) => exportAuditHistory(current.filters, control),
    onHelp: () => openTutorial(tutorialStepForRoute(resource)),
    onSearch: (value) => {
      current.filters.search = value;
      current.filters.page = 1;
      loadResource(resource, true);
    },
    onStatus: (value) => {
      current.filters.status = value;
      current.filters.page = 1;
      loadResource(resource, true);
    },
    onScope: (value) => {
      current.filters.application_id = value;
      current.filters.page = 1;
      loadResource(resource, true);
    },
    onPage: (value) => {
      current.filters.page = Math.max(1, value);
      loadResource(resource, true);
    },
    onClearFilters: () => {
      current.filters.search = "";
      current.filters.status = "";
      current.filters.page = 1;
      loadResource(resource, true);
    },
  };
}

function openAuditVerificationDialog(result) {
  const valid = result.valid === true;
  const checkedEvents = Number.isFinite(Number(result.checked_events))
    ? Number(result.checked_events)
    : 0;
  const totalEvents = Number.isFinite(Number(result.total_events))
    ? Number(result.total_events)
    : checkedEvents;
  const complete = result.complete === true;
  const firstInvalid = result.first_invalid_sequence === null || result.first_invalid_sequence === undefined
    ? "None"
    : String(result.first_invalid_sequence).slice(0, 40);
  const headHash = typeof result.head_hash === "string" ? result.head_hash.slice(0, 256) : "Not supplied";

  resetDialog();
  state.dialogMode = "view";
  state.dialogResource = "audit";
  dom.dialogEyebrow.textContent = "Audit integrity evidence";
  dom.dialogTitle.textContent = valid ? "Audit chain verified" : "Audit chain verification failed";
  dom.dialogDescription.append(element("p", {
    text: valid
      ? "Every returned event links to the expected predecessor and carries a valid integrity hash."
      : "The audit chain did not pass integrity verification. Preserve evidence and escalate to platform security.",
  }));

  const facts = [
    ["Result", valid ? "Valid" : "Invalid"],
    ["Coverage", complete ? "Complete" : "Incomplete"],
    ["Events checked", String(checkedEvents)],
    ["Total events", String(totalEvents)],
    ["First invalid sequence", firstInvalid],
    ["Verified head hash", headHash],
  ];
  dom.dialogFields.append(element(
    "dl",
    { className: "detail-grid" },
    facts.flatMap(([label, value]) => [element("dt", { text: label }), element("dd", { text: value })]),
  ));
  dom.dialogSubmit.hidden = true;
  dom.dialogCancel.textContent = "Close";
  showDialog();
  window.setTimeout(() => dom.dialogClose.focus(), 0);
}

async function verifyAuditIntegrity(control) {
  const originalLabel = control.textContent;
  control.disabled = true;
  control.textContent = "Verifying...";
  announce("Verifying the audit integrity chain.");
  try {
    const result = await client.request(auditVerificationPath());
    if (!result || typeof result !== "object" || typeof result.valid !== "boolean") {
      throw new ApiError("The audit verification response was incomplete.", { code: "invalid_response" });
    }
    openAuditVerificationDialog(result);
    const checkedEvents = Number.isFinite(Number(result.checked_events)) ? Number(result.checked_events) : 0;
    const message = result.valid
      ? `Audit integrity verified across ${checkedEvents} events.`
      : `Audit integrity failed${result.first_invalid_sequence == null ? "." : ` at sequence ${String(result.first_invalid_sequence).slice(0, 40)}.`}`;
    notify(message, result.valid ? "success" : "danger");
    announce(message);
  } catch (error) {
    if (error.status !== 401) notify(errorMessage(error), "danger");
  } finally {
    control.disabled = false;
    control.textContent = originalLabel;
  }
}

async function exportAuditHistory(filters, control) {
  const originalLabel = control.textContent;
  control.disabled = true;
  control.textContent = "Checking export...";
  announce("Preparing and verifying the filtered activity export. No file will be saved until its digest matches.");
  try {
    const path = auditExportPath(filters);
    const result = await client.downloadAuditExport(path);
    const fileName = localAuditExportFilename();
    const objectUrl = URL.createObjectURL(result.blob);
    const link = element("a", {
      href: objectUrl,
      download: fileName,
      className: "sr-only",
      text: "Download verified activity export",
    });
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    const scope = filters.search ? "matching the current search" : "for the complete activity history";
    const message = `Verified activity export downloaded ${scope}. The browser SHA-256 matched; preserve the first-line manifest with the NDJSON evidence.`;
    notify(message);
    announce(message);
  } catch (error) {
    if (error?.status === 401) return;
    const reason = error instanceof ApiError
      ? errorMessage(error)
      : "The current filters could not be represented safely by the verified export endpoint.";
    const message = `Activity export was not downloaded. ${reason} Retry once; treat a repeated digest mismatch as an integrity incident.`;
    notify(message, "danger");
    announce(message);
  } finally {
    control.disabled = false;
    control.textContent = originalLabel;
  }
}

function paintResource(resource) {
  const current = resourceState(resource);
  const extraPanels = [];
  if (resource === "policies") extraPanels.push(accessRuleGuidancePanel(), accessDecisionPanel());
  if (resource === "connections") extraPanels.push(secureConnectionsSummary(current.collection));
  renderResourcePage(dom.content, {
    resource,
    config: RESOURCE_CONFIG[resource],
    collection: current.collection,
    loading: current.loading,
    error: current.error,
    filters: current.filters,
    scopeOptions: current.scopeOptions,
    scopeOptionsComplete: current.scopeOptionsComplete,
    scopeOptionsError: current.scopeOptionsError,
    callbacks: resourceCallbacks(resource),
    extraPanels,
  });
}

function accessRuleGuidancePanel() {
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "access-rule-guidance-title" } },
    element("h3", { id: "access-rule-guidance-title", text: "Common access rules" }),
    element("p", { text: "Select Add access rule and start with one of these reviewed templates. Every template remains editable before it is saved." }),
    element(
      "div",
      { className: "template-card-grid" },
      Object.values(ACCESS_RULE_TEMPLATES).map((template) => element(
        "article",
        { className: "template-card" },
        element("strong", { text: template.label }),
        element("p", { text: template.summary }),
      )),
    ),
  );
}

function secureConnectionsSummary(collection) {
  const gateways = secureConnectionGroups(collection);
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "connection-summary-title" } },
    element("h3", { id: "connection-summary-title", text: "Connection protection at a glance" }),
    element("p", {
      text: "Each row below is one independently authenticated, application-bound VPN session. Its assertion and session carry exactly one application, while the gateway firewall still reduces access to that application's exact approved destination tuples.",
    }),
    gateways.length
      ? element("div", { className: "connection-gateway-grid" }, gateways.map((gateway) => element(
          "article",
          { className: "connection-gateway-card" },
          element("div", { className: "connection-gateway-card__heading" },
            element("strong", { text: gateway.gateway }),
            element("span", { className: "badge badge--success", text: `${gateway.count} active` }),
          ),
          element("ul", {}, gateway.applications.map((application) => element(
            "li",
            {},
            element("span", { text: application.application }),
            element("small", {
              text: `${application.count} ${application.count === 1 ? "connection" : "connections"} - ${application.verifiedPqc === application.count ? "verified hybrid PQC" : application.verifiedPqc ? `${application.verifiedPqc} verified hybrid; ${application.count - application.verifiedPqc} classical` : "classical IKEv2"}`,
            }),
          ))),
        )))
      : element("p", { className: "field__hint", text: "No active tunnels are currently reported." }),
    collection.total > collection.items.length
      ? element("p", { className: "field__hint", text: "This gateway summary covers the connections on the current page. Use the table pages to review the remaining records." })
      : null,
    element("div", { className: "inline-alert inline-alert--info" },
      element("strong", { text: "Application binding is enforced; cryptographic proof is separate" }),
      element("p", {
        text: "New assertions and session records are bound to one application and a fresh tunnel instance. The row is still labeled classical IKEv2 unless independently verified hybrid negotiation and downgrade-rejection evidence is attached; the row by itself is not proof of PQC or of a dedicated CHILD_SA.",
      }),
    ),
  );
}

function useDemoDeviceForAccessCheck(device) {
  state.accessCheck.values = {
    ...state.accessCheck.values,
    device_id: String(device?.id ?? ""),
    certificate_serial: String(device?.certificate_serial ?? ""),
    posture_state: String(device?.posture_state ?? state.accessCheck.values.posture_state ?? "compliant"),
  };
  state.accessCheck.result = null;
  state.accessCheck.error = null;
  paintResource("policies");
  notify(`Selected ${displayText(device?.hostname ?? device?.external_id, "device")} for access check.`);
}

function accessDecisionPanel() {
  const values = state.accessCheck.values;
  const result = state.accessCheck.result;
  const error = state.accessCheck.error;
  const demoResult = state.demoDeviceAccess.result;
  const demoError = state.demoDeviceAccess.error;
  const ids = {
    identity: "access-check-identity-id",
    device: "access-check-device-id",
    application: "access-check-application-fqdn",
    zone: "access-check-source-zone",
    posture: "access-check-posture-state",
    serial: "access-check-certificate-serial",
    mfa: "access-check-mfa",
    output: "access-check-result",
    demoOutput: "demo-device-access-result",
  };
  const textInput = (id, label, name, placeholder = "") => element(
    "div",
    { className: "field" },
    element("label", { htmlFor: id, text: label }),
    element("input", {
      id,
      name,
      type: "text",
      required: true,
      maxLength: name === "application_fqdn" || name === "source_zone" ? 100 : name === "certificate_serial" ? 128 : 36,
      value: values[name] ?? "",
      placeholder,
      autocomplete: "off",
    }),
  );
  const resultNode = result
    ? element(
        "div",
        { id: ids.output, className: "decision-result", role: "status" },
        element("strong", { text: result.decision === "allow" ? "Allowed" : "Denied" }),
        element("span", { text: `Reason: ${humanize(result.reason ?? "unknown")}` }),
        element("span", { text: `Policy: ${displayText(result.policy_id, "none")}` }),
        element("span", { text: `Application: ${displayText(result.application_fqdn, "unknown")}` }),
        element("span", { text: `Gateway policy epoch: ${displayText(result.gateway_policy_epoch, "unknown")}` }),
        result.backend_pool?.length
          ? element("span", { text: `Backends: ${result.backend_pool.map((backend) => `${backend.name}:${backend.protocol}/${backend.host}:${backend.port}`).join(", ")}` })
          : element("span", { text: "Backends: none disclosed" }),
      )
    : null;
  const errorNode = error
    ? element("p", { id: ids.output, className: "field__error", role: "alert", text: error })
    : null;
  const demoResultNode = demoResult
    ? element(
        "div",
        { id: ids.demoOutput, className: "decision-result", role: "status" },
        element("strong", { text: `Demo action: ${humanize(demoResult.action ?? "complete")}` }),
        "changed" in demoResult ? element("span", { text: `Policy changed: ${demoResult.changed ? "yes" : "no"}` }) : null,
        demoResult.policy ? element("span", { text: `Policy version: ${displayText(demoResult.policy.version, "unknown")}` }) : null,
        demoResult.gateway_policy_epoch ? element("span", { text: `Gateway policy epoch: ${displayText(demoResult.gateway_policy_epoch, "unknown")}` }) : null,
        demoResult.user_scope ? element("span", {
          text: `User scope: ${humanize(demoResult.user_scope.principal_mode)}${
            demoResult.user_scope.allowed_identity_ids?.length ? ` (${demoResult.user_scope.allowed_identity_ids.join(", ")})` : ""
          }`,
        }) : null,
        demoResult.device ? element("span", { text: `Device: ${demoResult.device.hostname} (${demoResult.device.allowed ? "allowed" : "not allowed"})` }) : null,
        Array.isArray(demoResult.devices)
          ? element(
              "div",
              { className: "demo-device-picker" },
              element("strong", { text: "Registered demo devices" }),
              demoResult.devices.length
                ? demoResult.devices.map((item) => element(
                    "div",
                    { className: "demo-device-picker__item" },
                    element("span", {
                      text: `${displayText(item.hostname, "unknown host")} / ${displayText(item.external_id, "no external id")} - ${
                        item.allowed ? "allowed" : "blocked"
                      }, cert ${displayText(item.certificate_serial, "missing")}, posture ${displayText(item.posture_state, "unknown")}`,
                    }),
                    button("Use device", {
                      type: "button",
                      className: "button button--ghost",
                      on: { click: () => useDemoDeviceForAccessCheck(item) },
                    }),
                  ))
                : element("span", { text: "No registered demo devices found." }),
            )
          : null,
      )
    : null;
  const demoErrorNode = demoError
    ? element("p", { id: ids.demoOutput, className: "field__error", role: "alert", text: demoError })
    : null;
  const form = element(
    "form",
    {
      className: "access-check-form",
      on: {
        submit: async (event) => {
          event.preventDefault();
          await runAccessDecisionCheck(captureAccessCheckValues(event.currentTarget));
        },
      },
    },
    element(
      "div",
      { className: "form-grid" },
      textInput(ids.identity, "Person record ID", "identity_id", "Choose the person's record ID"),
      textInput(ids.device, "Computer record ID", "device_id", "Choose the registered computer's ID"),
      textInput(ids.application, "Application address", "application_fqdn", "app.securetransmission.local"),
      textInput(ids.zone, "VPN client zone", "source_zone", "vpn-clients"),
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: ids.posture, text: "Posture state" }),
        element(
          "select",
          { id: ids.posture, name: "posture_state", required: true, value: values.posture_state },
          ["compliant", "noncompliant", "unknown"].map((status) => element("option", {
            value: status,
            text: humanize(status),
            selected: values.posture_state === status,
          })),
        ),
      ),
      textInput(ids.serial, "Computer certificate serial", "certificate_serial", "Copied from the computer record"),
      element(
        "div",
        { className: "field field--checkbox" },
        element("input", { id: ids.mfa, name: "mfa", type: "checkbox", checked: values.mfa }),
        element("label", { htmlFor: ids.mfa, text: "MFA satisfied" }),
        element("p", { className: "field__hint", text: "The gateway sends true only after a fresh MFA-backed tunnel assertion." }),
      ),
    ),
    element(
      "div",
      { className: "transition-box__controls" },
      button(state.accessCheck.busy ? "Checking access..." : "Check application access", {
        type: "submit",
        className: "button button--primary",
        disabled: state.accessCheck.busy,
      }),
      button(state.demoDeviceAccess.busy ? "Updating..." : "Grant this device", {
        type: "button",
        className: "button button--secondary",
        disabled: state.demoDeviceAccess.busy,
        on: { click: async (event) => runDemoDeviceAccess("grant", event.currentTarget.closest("form")) },
      }),
      button(state.demoDeviceAccess.busy ? "Updating..." : "Revoke this device", {
        type: "button",
        className: "button button--secondary",
        disabled: state.demoDeviceAccess.busy,
        on: { click: async (event) => runDemoDeviceAccess("revoke", event.currentTarget.closest("form")) },
      }),
      button(state.demoDeviceAccess.busy ? "Updating..." : "Allow any user on device", {
        type: "button",
        className: "button button--secondary",
        disabled: state.demoDeviceAccess.busy,
        on: { click: async (event) => runDemoDeviceAccess("set-user-scope", event.currentTarget.closest("form"), { user_scope: "any_authenticated_on_device" }) },
      }),
      button(state.demoDeviceAccess.busy ? "Updating..." : "Restrict to identity", {
        type: "button",
        className: "button button--secondary",
        disabled: state.demoDeviceAccess.busy,
        on: { click: async (event) => runDemoDeviceAccess("set-user-scope", event.currentTarget.closest("form"), { user_scope: "selected_identity" }) },
      }),
      button(state.demoDeviceAccess.busy ? "Loading..." : "List demo devices", {
        type: "button",
        className: "button button--ghost",
        disabled: state.demoDeviceAccess.busy,
        on: { click: async (event) => runDemoDeviceAccess("list", event.currentTarget.closest("form")) },
      }),
    ),
  );

  return element(
    "details",
    { className: "transition-box advanced-access-check" },
    element("summary", { id: "access-check-title", text: "Test an access decision (advanced)" }),
    element("p", {
      text: "Confirm whether one person and computer would be allowed to open an application. The test uses the same audited decision service as the gateway.",
    }),
    form,
    resultNode,
    errorNode,
    demoResultNode,
    demoErrorNode,
  );
}

function captureAccessCheckValues(form) {
  const formData = new FormData(form);
  const nextValues = {
    identity_id: String(formData.get("identity_id") ?? "").trim(),
    device_id: String(formData.get("device_id") ?? "").trim(),
    application_fqdn: String(formData.get("application_fqdn") ?? "").trim().toLowerCase(),
    source_zone: String(formData.get("source_zone") ?? "").trim(),
    posture_state: String(formData.get("posture_state") ?? "").trim(),
    certificate_serial: String(formData.get("certificate_serial") ?? "").trim(),
    mfa: formData.has("mfa"),
  };
  state.accessCheck.values = nextValues;
  return nextValues;
}

async function runAccessDecisionCheck(values) {
  state.accessCheck.busy = true;
  state.accessCheck.error = null;
  state.accessCheck.result = null;
  paintResource("policies");
  try {
    state.accessCheck.result = await client.create("/policy/decide", values);
    notify(`Access decision: ${humanize(state.accessCheck.result.decision)} (${humanize(state.accessCheck.result.reason)}).`);
  } catch (error) {
    state.accessCheck.error = errorMessage(error);
    notify("Access decision check failed.", "danger");
  } finally {
    state.accessCheck.busy = false;
    if (state.route === "policies" && state.authenticated) paintResource("policies");
  }
}

async function runDemoDeviceAccess(action, form, options = {}) {
  const values = captureAccessCheckValues(form);
  state.demoDeviceAccess.busy = true;
  state.demoDeviceAccess.error = null;
  state.demoDeviceAccess.result = null;
  paintResource("policies");
  try {
    if (!["list", "set-user-scope"].includes(action) && !UUID_PATTERN.test(values.device_id)) {
      throw new ApiError("Enter a valid registered Device UUID before changing demo access.", { code: "invalid_device_id" });
    }
    if (action === "set-user-scope" && options.user_scope === "selected_identity" && !UUID_PATTERN.test(values.identity_id)) {
      throw new ApiError("Enter a valid Identity UUID before restricting demo access to one user.", { code: "invalid_identity_id" });
    }
    const payload = {
      action,
      application_fqdn: values.application_fqdn || "restricted-app.campus.internal",
    };
    if (action !== "list") payload.device_id = values.device_id;
    if (action === "set-user-scope") {
      payload.user_scope = options.user_scope;
      delete payload.device_id;
      if (options.user_scope === "selected_identity") payload.identity_id = values.identity_id;
    }
    state.demoDeviceAccess.result = await client.create("/demo/device-access", payload);
    notify(action === "list"
      ? "Loaded demo device access state."
      : action === "set-user-scope"
        ? "Demo user access scope updated."
        : `Demo device access ${action === "grant" ? "granted" : "revoked"}.`);
  } catch (error) {
    state.demoDeviceAccess.error = errorMessage(error);
    notify("Demo device access update failed.", "danger");
  } finally {
    state.demoDeviceAccess.busy = false;
    if (state.route === "policies" && state.authenticated) paintResource("policies");
  }
}

async function loadResource(resource, force = false) {
  const current = resourceState(resource);
  if (current.loading && !force) return;
  state.loadSequence += 1;
  const loadId = current.loadId + 1;
  current.loadId = loadId;
  current.loading = true;
  current.error = null;
  const computerWorkspaceActive = resource === "devices" && state.route === "devices";
  if (state.route === resource && !computerWorkspaceActive) paintResource(resource);

  const params = {
    page: current.filters.page,
    page_size: current.filters.page_size,
    search: current.filters.search,
    status: current.filters.status,
  };

  try {
    const approvedChangesLookup = ["applications", "policies"].includes(resource)
      ? client.collection(endpointFor("change-requests"), { page: 1, page_size: 100, status: "approved" })
        .catch((error) => {
          if (error.status === 401) throw error;
          return { items: [], total: 101, unavailable: true };
        })
      : null;
    if (resource === "artifacts") {
      current.scopeOptionsError = null;
      try {
        const applications = await client.collection(endpointFor("applications"), { page: 1, page_size: 100 });
        if (current.loadId !== loadId) return;
        current.scopeOptions = applications.items
          .filter(isArtifactEligibleApplication)
          .map((application) => referenceOption(application, ["name", "fqdn"], "applications"))
          .filter(Boolean);
        current.scopeOptionsComplete = Number(applications.total) <= 100;
      } catch (error) {
        if (error.status === 401) throw error;
        current.scopeOptions = [];
        current.scopeOptionsComplete = false;
        current.scopeOptionsError = "Application names could not be loaded. An exact application record ID can still be used.";
      }
      if (!current.filters.application_id) {
        current.collection = { items: [], total: 0, page: 1, page_size: current.filters.page_size };
        return;
      }
    }

    const collectionPath = resource === "artifacts"
      ? applicationArtifactsPath(current.filters.application_id)
      : endpointFor(resource);
    let collection;
    if (resource === "connections") {
      const applicationLookup = client.collection(endpointFor("applications"), { page: 1, page_size: 100 })
        .catch((error) => {
          if (error.status === 401) throw error;
          return { items: [] };
        });
      const [sessions, applications] = await Promise.all([
        client.collection(collectionPath, params),
        applicationLookup,
      ]);
      collection = attachConnectionApplicationNames(sessions, applications.items);
    } else if (["audit", "change-requests"].includes(resource)) {
      const identityLookup = client.collection(endpointFor("identities"), { page: 1, page_size: 100 })
        .catch((error) => {
          if (error.status === 401) throw error;
          return { items: [] };
        });
      const [records, identities] = await Promise.all([
        client.collection(collectionPath, params),
        identityLookup,
      ]);
      collection = resource === "audit"
        ? attachAuditIdentityNames(records, identities.items)
        : attachApprovalIdentityNames(records, identities.items);
    } else if (approvedChangesLookup) {
      const [records, approvedChanges] = await Promise.all([
        client.collection(collectionPath, params),
        approvedChangesLookup,
      ]);
      collection = records;
      current.approvedChanges = approvedChanges.items;
      current.approvedChangesComplete = !approvedChanges.unavailable && Number(approvedChanges.total) <= 100;
    } else {
      collection = await client.collection(collectionPath, params);
    }
    if (resource === "artifacts") {
      const selectedApplication = current.scopeOptions.find((option) => option.value === current.filters.application_id);
      if (selectedApplication) {
        collection = {
          ...collection,
          items: collection.items.map((artifact) => ({
            ...artifact,
            application_display_name: selectedApplication.label,
          })),
        };
      }
    }
    if (current.loadId !== loadId) return;
    current.collection = collection;
  } catch (error) {
    if (current.loadId !== loadId) return;
    if (error.status === 401) return;
    current.error = new Error(errorMessage(error));
  } finally {
    if (current.loadId !== loadId) return;
    current.loading = false;
    if (state.route === resource && state.authenticated) {
      if (computerWorkspaceActive) await computers.load();
      else paintResource(resource);
      dom.content.focus({ preventScroll: true });
    }
  }
}

async function dashboardFallback() {
  const requests = [
    ["applications", {}],
    ["devices", {}],
    ["identities", { page_size: 100 }],
    ["change-requests", { status: "submitted" }],
    ["audit", { page_size: 8 }],
  ];
  const results = await Promise.allSettled([
    ...requests.map(([resource, params]) => client.collection(endpointFor(resource), { page: 1, page_size: 1, ...params })),
    client.request("/health/ready"),
  ]);
  if (results.every((result) => result.status === "rejected")) {
    throw results[0].reason;
  }
  const collectionAt = (index) => results[index].status === "fulfilled"
    ? results[index].value
    : { items: [], total: 0 };
  const auditResult = results[4].status === "fulfilled"
    ? results[4].value
    : { items: [] };
  const healthResult = results[5].status === "fulfilled" ? results[5].value : null;
  return {
    counts: {
      applications: collectionAt(0).total,
      devices: collectionAt(1).total,
      identities: collectionAt(2).total,
      pending_changes: collectionAt(3).total,
    },
    recent_activity: attachAuditIdentityNames(auditResult, collectionAt(2).items).items,
    health: healthResult
      ? [
          { name: "Control plane", status: healthResult.status === "ready" ? "healthy" : healthResult.status },
          ...Object.entries(healthResult.checks ?? {}).map(([name, status]) => ({ name, status })),
        ]
      : [{ name: "Control plane readiness", status: "unavailable" }],
  };
}

async function loadDashboard() {
  const sequence = ++state.loadSequence;
  const loadId = state.dashboard.loadId + 1;
  state.dashboard.loadId = loadId;
  state.dashboard.loading = true;
  state.dashboard.error = null;
  renderDashboard(dom.content, { ...state.dashboard, onRefresh: loadDashboard, onTutorial: () => openTutorial(0) });
  try {
    let data;
    try {
      data = await client.request(endpointFor("dashboard"));
    } catch (error) {
      if (error.status !== 404) throw error;
      data = await dashboardFallback();
    }
    if (state.dashboard.loadId !== loadId) return;
    state.dashboard.data = data;
  } catch (error) {
    if (state.dashboard.loadId !== loadId) return;
    if (error.status === 401) return;
    state.dashboard.error = new Error(errorMessage(error));
  } finally {
    if (state.dashboard.loadId !== loadId) return;
    state.dashboard.loading = false;
    if (state.route === "dashboard" && state.authenticated && sequence === state.loadSequence) {
      renderDashboard(dom.content, { ...state.dashboard, onRefresh: loadDashboard, onTutorial: () => openTutorial(0) });
      dom.content.focus({ preventScroll: true });
    }
  }
}

async function loadIntegrationStatus() {
  const loadId = state.integration.loadId + 1;
  state.integration.loadId = loadId;
  state.integration.loading = true;
  state.integration.error = null;
  renderIntegrationPage(dom.content, { ...state.integration, onRefresh: loadIntegrationStatus });
  try {
    const [capabilities, hexdns, hexshield] = await Promise.all([
      client.request("/integrations/capabilities"),
      client.request("/integrations/sources/hexdns/status"),
      client.request("/integrations/sources/hexshield/status"),
    ]);
    if (state.integration.loadId !== loadId) return;
    state.integration.data = { capabilities, sources: [hexdns, hexshield] };
  } catch (error) {
    if (state.integration.loadId !== loadId || error.status === 401) return;
    state.integration.error = new Error(errorMessage(error));
  } finally {
    if (state.integration.loadId !== loadId) return;
    state.integration.loading = false;
    if (state.route === "integrations" && state.authenticated) {
      renderIntegrationPage(dom.content, { ...state.integration, onRefresh: loadIntegrationStatus });
      dom.content.focus({ preventScroll: true });
    }
  }
}

function renderCurrentRoute(options = {}) {
  if (!state.authenticated) return;
  updateRouteChrome();
  if (state.route === "devices") {
    computers.show(dom.content, options);
    return;
  }
  computers.hide();
  if (state.route === "dashboard") {
    if (options.refresh || !state.dashboard.data) loadDashboard();
    else renderDashboard(dom.content, { ...state.dashboard, onRefresh: loadDashboard, onTutorial: () => openTutorial(0) });
    return;
  }
  if (state.route === "integrations") {
    if (options.refresh || !state.integration.data) loadIntegrationStatus();
    else renderIntegrationPage(dom.content, { ...state.integration, onRefresh: loadIntegrationStatus });
    return;
  }
  const current = resourceState(state.route);
  if (options.refresh || (!current.collection.items.length && !current.error)) loadResource(state.route, true);
  else paintResource(state.route);
}

function createFormControl(field, values = {}) {
  const id = `dialog-field-${field.name}`;
  const errorId = `${id}-error`;
  const hintId = field.hint ? `${id}-hint` : "";
  const hasInitialValue = Object.prototype.hasOwnProperty.call(values, field.name);
  const initialValue = hasInitialValue ? values[field.name] : field.value;

  if (field.type === "checkbox") {
    const input = element("input", {
      id,
      name: field.name,
      type: "checkbox",
      checked: hasInitialValue ? Boolean(initialValue) : Boolean(field.checked),
    });
    return element(
      "div",
      { className: `field field--checkbox${field.wide ? " field--wide" : ""}` },
      input,
      element("label", { htmlFor: id, text: field.label }),
      element("p", { id: errorId, className: "field__error", hidden: true }),
    );
  }

  let control;
  if (field.type === "select") {
    const initialValues = field.multiple
      ? new Set(Array.isArray(initialValue) ? initialValue.map(String) : String(initialValue ?? "").split(/[,\n]/u).map((value) => value.trim()).filter(Boolean))
      : new Set();
    const knownOptionValues = new Set(field.options.map((option) => String(typeof option === "object" ? option.value : option)));
    const customInitialOption = !field.multiple
      && field.allowCustomOption
      && initialValue !== null
      && initialValue !== undefined
      && String(initialValue)
      && !knownOptionValues.has(String(initialValue))
      ? element("option", { value: String(initialValue), text: `Current custom value (${humanize(String(initialValue))})` })
      : null;
    control = element(
      "select",
      {
        id,
        name: field.name,
        required: Boolean(field.required),
        multiple: Boolean(field.multiple),
        size: field.multiple ? Math.min(8, Math.max(3, field.options.length)) : undefined,
      },
      field.multiple ? null : element("option", { value: "", text: "Select an option", disabled: true, selected: true }),
      field.options.map((option) => {
        const value = typeof option === "object" ? option.value : option;
        const label = typeof option === "object" ? option.label : humanize(option);
        const dataset = typeof option === "object" ? option.dataset : undefined;
        return element("option", { value, text: label, dataset, selected: field.multiple && initialValues.has(String(value)) });
      }),
      customInitialOption,
    );
    if (!field.multiple && initialValue !== null && initialValue !== undefined) {
      control.value = String(initialValue);
    }
  } else if (field.type === "textarea") {
    control = element("textarea", {
      id,
      name: field.name,
      required: Boolean(field.required),
      placeholder: field.placeholder ?? "",
      maxLength: field.maxLength ?? 4000,
      value: initialValue ?? "",
    });
  } else {
    control = element("input", {
      id,
      name: field.name,
      type: field.type ?? "text",
      required: Boolean(field.required),
      placeholder: field.placeholder ?? "",
      maxLength: field.maxLength,
      minLength: field.minLength,
      min: field.min,
      max: field.max,
      value: initialValue ?? "",
      readOnly: Boolean(field.readOnly),
      autocomplete: field.autocomplete ?? "off",
    });
  }

  const describedBy = [hintId, errorId].filter(Boolean).join(" ");
  if (describedBy) control.setAttribute("aria-describedby", describedBy);
  return element(
    "div",
    { className: `field${field.wide ? " field--wide" : ""}` },
    element("label", { htmlFor: id, text: `${field.label}${field.required ? " *" : ""}` }),
    control,
    field.hint ? element("p", { id: hintId, className: "field__hint", text: field.hint }) : null,
    element("p", { id: errorId, className: "field__error", hidden: true }),
  );
}

function renderDialogFields(fields, values = {}) {
  if (!fields.some((field) => field.section || field.advanced)) {
    return element("div", { className: "form-grid" }, fields.map((field) => createFormControl(field, values)));
  }

  const sections = [];
  let current = null;
  const advanced = [];
  for (const field of fields) {
    if (field.advanced) {
      advanced.push(field);
      continue;
    }
    if (!current || field.section) {
      current = { title: field.section ?? "Rule details", fields: [] };
      sections.push(current);
    }
    current.fields.push(field);
  }

  return element(
    "div",
    { className: "guided-form" },
    sections.map((section) => element(
      "fieldset",
      { className: "guided-form__section" },
      element("legend", { text: section.title }),
      element("div", { className: "form-grid" }, section.fields.map((field) => createFormControl(field, values))),
    )),
    advanced.length
      ? element(
          "details",
          { className: "advanced-controls" },
          element("summary", { text: "Advanced controls" }),
          element("p", { className: "field__hint", text: "Most administrators can keep these reviewed defaults." }),
          element("div", { className: "form-grid" }, advanced.map((field) => createFormControl(field, values))),
        )
      : null,
  );
}

function applyAccessRuleTemplate(templateName) {
  const values = accessRuleTemplateValues(templateName);
  for (const [name, value] of Object.entries(values)) {
    if (name === "rule_template") continue;
    const controls = [...dom.dialogFields.querySelectorAll(`[name="${CSS.escape(name)}"]`)];
    if (!controls.length) continue;
    if (controls[0].type === "checkbox") {
      controls[0].checked = Boolean(value);
    } else if (controls[0].multiple) {
      const selected = new Set(Array.isArray(value) ? value.map(String) : String(value ?? "").split(/[,\n]/u).map((item) => item.trim()).filter(Boolean));
      for (const option of controls[0].options) option.selected = selected.has(option.value);
    } else {
      controls[0].value = value ?? "";
    }
  }
  const template = ACCESS_RULE_TEMPLATES[templateName] ?? ACCESS_RULE_TEMPLATES.standard;
  const summary = dom.dialogFields.querySelector("#access-rule-template-summary");
  if (summary) summary.textContent = template.summary;
  announce(`${template.label} defaults applied. Review the choices before saving.`);
}

function wireAccessRuleTemplate() {
  const templateSelect = dom.dialogFields.querySelector('[name="rule_template"]');
  if (!templateSelect) return;
  const summary = element("p", {
    id: "access-rule-template-summary",
    className: "inline-alert inline-alert--info",
    text: (ACCESS_RULE_TEMPLATES[templateSelect.value] ?? ACCESS_RULE_TEMPLATES.standard).summary,
  });
  templateSelect.closest(".field")?.append(summary);
  templateSelect.addEventListener("change", () => applyAccessRuleTemplate(templateSelect.value));
}

function referenceOption(item, labelKeys, fallback, option = {}) {
  const value = recordId(item, fallback);
  const label = displayText(pick(item, ...labelKeys), value);
  return value ? { value, label: `${option.prefix ? `${option.prefix}: ` : ""}${label} (${value.slice(0, 8)})`, dataset: option.dataset } : null;
}

async function friendlyDialogFields(resource) {
  const fields = RESOURCE_CONFIG[resource].fields.map((field) => ({ ...field, options: field.options ? [...field.options] : undefined }));
  if (resource === "devices") {
    try {
      const identities = await client.collection(endpointFor("identities"), { page: 1, page_size: 100 });
      const ownerField = fields.find((field) => field.name === "owner_identity_id");
      if (ownerField && Number(identities.total) <= 100 && identities.items.length) {
        ownerField.type = "select";
        ownerField.options = [
          { value: "", label: "No assigned owner" },
          ...identities.items
            .map((identity) => referenceOption(identity, ["display_name", "username"], "identities"))
            .filter(Boolean),
        ];
        ownerField.hint = "Choose the named owner when one person is responsible for this computer.";
      }
    } catch (error) {
      if (error.status === 401) throw error;
    }
    return fields;
  }
  if (!['policies', 'artifacts', 'change-requests'].includes(resource)) return fields;

  const requests = resource === "change-requests"
    ? [
      client.collection(endpointFor("applications"), { page: 1, page_size: 100 }),
      client.collection(endpointFor("identities"), { page: 1, page_size: 100 }),
      client.collection(endpointFor("devices"), { page: 1, page_size: 100 }),
      client.collection(endpointFor("policies"), { page: 1, page_size: 100 }),
    ]
    : [client.collection(endpointFor("applications"), { page: 1, page_size: 100 })];
  if (resource === "policies") requests.push(
      client.collection(endpointFor("identities"), { page: 1, page_size: 100 }),
      client.collection(endpointFor("devices"), { page: 1, page_size: 100 }),
    );
  const results = await Promise.allSettled(requests);
  const applications = results[0].status === "fulfilled" ? results[0].value : null;
  const identities = results[1]?.status === "fulfilled" ? results[1].value : null;
  const devices = results[2]?.status === "fulfilled" ? results[2].value : null;
  const policies = resource === "change-requests" && results[3]?.status === "fulfilled" ? results[3].value : null;
  const optionsFor = (collection, labelKeys, fallback) => collection?.items
    ?.map((item) => referenceOption(item, labelKeys, fallback))
    .filter(Boolean) ?? [];

  for (const field of fields) {
    const applicationOptions = optionsFor(
      resource === "artifacts" && applications
        ? { ...applications, items: applications.items.filter(isArtifactEligibleApplication) }
        : applications,
      ["name", "fqdn"],
      "applications",
    );
    const identityOptions = optionsFor(identities, ["display_name", "username"], "identities");
    const deviceOptions = optionsFor(devices, ["hostname", "external_id"], "devices");
    if (field.name === "application_id" && applications?.total <= 100 && applicationOptions.length) {
      field.type = "select";
      field.options = applicationOptions;
    }
    if (field.name === "allowed_identity_ids" && identities?.total <= 100 && identityOptions.length) {
      field.type = "select";
      field.multiple = true;
      field.options = identityOptions;
      field.hint = "Select one or more people. Hold Ctrl (Windows) or Command (macOS) to select several.";
    }
    if (field.name === "allowed_device_ids" && devices?.total <= 100 && deviceOptions.length) {
      field.type = "select";
      field.multiple = true;
      field.options = deviceOptions;
      field.hint = "Select one or more registered computers. Hold Ctrl (Windows) or Command (macOS) to select several.";
    }
  }

  if (resource === "change-requests") {
    const collections = [applications, identities, devices, policies];
    const completeReferences = collections.every((collection) => collection && Number(collection.total) <= 100);
    const referenceSets = [
      ["application", applications, ["name", "fqdn"], "applications"],
      ["device", devices, ["hostname", "external_id"], "devices"],
      ["identity", identities, ["display_name", "username"], "identities"],
      ["policy", policies, ["name", "description"], "policies"],
    ];
    const referenceOptions = referenceSets.flatMap(([resourceType, collection, labelKeys, fallback]) => (
      collection?.items?.map((item) => referenceOption(item, labelKeys, fallback, {
        prefix: humanize(resourceType),
        dataset: {
          resourceType,
          recordVersion: item.version,
          recordStatus: item.status ?? "",
          recordEnabled: typeof item.enabled === "boolean" ? String(item.enabled) : "",
        },
      })).filter(Boolean) ?? []
    ));
    const resourceIndex = fields.findIndex((field) => field.name === "resource_id");
    if (completeReferences && referenceOptions.length && resourceIndex >= 0) {
      fields[resourceIndex] = {
        ...fields[resourceIndex],
        type: "select",
        options: referenceOptions,
        label: "Affected record",
        hint: "Choose by friendly name. The short record ID remains visible so the independent reviewer can confirm the exact binding.",
      };
      fields.splice(resourceIndex + 1, 0, {
        name: "reviewed_change_action",
        label: "Common exact change (optional draft helper)",
        type: "select",
        options: [],
        allowCustomOption: true,
        wide: true,
        hint: "Available common actions follow the selected record's current state. Choosing one drafts the exact version-bound JSON below; it does not approve or apply anything.",
      });
    }
  }
  return fields;
}

function wireReviewedChangeDraft() {
  const resourceSelect = dom.dialogFields.querySelector('[name="resource_id"]');
  const resourceType = dom.dialogFields.querySelector('[name="resource_type"]');
  const actionSelect = dom.dialogFields.querySelector('[name="reviewed_change_action"]');
  const proposedChange = dom.dialogFields.querySelector('[name="proposed_change"]');
  if (!resourceSelect || !resourceType || !actionSelect || !proposedChange) return;

  const previewSummary = element("p", { text: "Choose a friendly record and a common change to build a version-bound draft." });
  const previewJson = element("pre", { className: "code-preview", text: "No exact change drafted yet." });
  dom.dialogFields.append(element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "reviewed-change-preview-title" } },
    element("h3", { id: "reviewed-change-preview-title", text: "Reviewed change preview" }),
    previewSummary,
    previewJson,
    element("p", {
      className: "field__hint",
      text: "This helper only drafts input. A different named administrator must independently compare the external ticket, its SHA-256 evidence fingerprint, this exact JSON, the rollback plan, and the implementation window before approval.",
    }),
  ));

  const selectedRecord = () => {
    const option = resourceSelect.selectedOptions?.[0];
    if (!option?.value || !option.dataset.resourceType) return null;
    return {
      resourceType: option.dataset.resourceType,
      record: {
        version: Number(option.dataset.recordVersion),
        status: option.dataset.recordStatus || undefined,
        enabled: option.dataset.recordEnabled === "" ? undefined : option.dataset.recordEnabled === "true",
      },
    };
  };

  const renderExactJson = (summary = "Exact JSON entered for independent review.") => {
    previewSummary.textContent = summary;
    try {
      previewJson.textContent = JSON.stringify(JSON.parse(proposedChange.value), null, 2);
    } catch {
      previewJson.textContent = proposedChange.value.trim() || "No exact change drafted yet.";
    }
  };

  const resetActions = () => {
    const selected = selectedRecord();
    const options = selected ? reviewedChangeOptions(selected.resourceType, selected.record) : [];
    actionSelect.replaceChildren(
      element("option", {
        value: "",
        text: options.length ? "Choose a common exact change" : "No common draft for this record type",
        selected: true,
      }),
      options.map((option) => element("option", { value: option.value, text: option.label })),
    );
    actionSelect.disabled = options.length === 0;
    if (!selected) {
      previewSummary.textContent = "Choose a friendly record and a common change to build a version-bound draft.";
      previewJson.textContent = proposedChange.value.trim() || "No exact change drafted yet.";
      return;
    }
    resourceType.value = selected.resourceType;
    previewSummary.textContent = options.length
      ? "Choose a common action. Nothing is approved or applied by this draft helper."
      : "This record type needs an exact implementation JSON supplied and reviewed by the responsible technical owner.";
    previewJson.textContent = proposedChange.value.trim() || "No exact change drafted yet.";
  };

  resourceSelect.addEventListener("change", resetActions);
  resourceType.addEventListener("change", () => {
    const selected = selectedRecord();
    if (selected && selected.resourceType !== resourceType.value) {
      resourceSelect.value = "";
      resetActions();
    }
  });
  actionSelect.addEventListener("change", () => {
    const selected = selectedRecord();
    if (!selected || !actionSelect.value) return;
    try {
      const draft = buildReviewedChangeDraft(selected.resourceType, selected.record, actionSelect.value);
      proposedChange.value = JSON.stringify(draft.proposed_change, null, 2);
      renderExactJson(draft.summary);
      announce("Exact version-bound change draft prepared for review.");
    } catch (error) {
      previewSummary.textContent = error.message;
      previewJson.textContent = "No exact change drafted.";
    }
  });
  proposedChange.addEventListener("input", () => renderExactJson("Exact JSON edited; review the current value before requesting approval."));
  resetActions();
}

function resetDialog() {
  dom.dialogForm.reset();
  clear(dom.dialogFields);
  clear(dom.dialogDescription);
  dom.dialogError.textContent = "";
  dom.dialogError.hidden = true;
  dom.dialogSubmit.hidden = false;
  dom.dialogSubmit.disabled = false;
  dom.dialogCancel.textContent = "Cancel";
  state.dialogFieldsConfig = null;
}

function showDialog() {
  if (dom.dialog.open) return;
  if (typeof dom.dialog.showModal === "function") dom.dialog.showModal();
  else dom.dialog.setAttribute("open", "");
}

function closeDialog() {
  if (!dom.dialog.open) return;
  if (typeof dom.dialog.close === "function") dom.dialog.close();
  else dom.dialog.removeAttribute("open");
}

async function openCreateDialog(resource, initialValues = {}) {
  const config = RESOURCE_CONFIG[resource];
  const fields = await friendlyDialogFields(resource);
  resetDialog();
  state.dialogMode = "create";
  state.dialogResource = resource;
  state.dialogItem = null;
  state.dialogFieldsConfig = fields;
  dom.dialogEyebrow.textContent = "New controlled record";
  dom.dialogTitle.textContent = config.createLabel;
  dom.dialogDescription.append(element("p", { text: config.createDescription }));
  if (resource === "change-requests") {
    dom.dialogDescription.append(element(
      "ul",
      { className: "dialog-safety-list" },
      element("li", { text: "The requester may submit this draft but cannot approve their own request." }),
      element("li", { text: "The external ticket ID and SHA-256 evidence fingerprint must come from the independent authoritative approval or evidence system." }),
      element("li", { text: "At execution, the server checks the exact JSON, current record version, approval window, evidence, and a different named approver." }),
    ));
  }
  dom.dialogFields.append(renderDialogFields(fields, initialValues));
  if (resource === "policies") wireAccessRuleTemplate();
  if (resource === "change-requests") wireReviewedChangeDraft();
  dom.dialogSubmit.textContent = config.createLabel;
  showDialog();
  window.setTimeout(() => dom.dialogFields.querySelector("input, select, textarea")?.focus(), 0);
}

function policyFormValues(item) {
  return Object.fromEntries(RESOURCE_CONFIG.policies.fields.map((field) => {
    if (field.name === "change_request_id") return [field.name, ""];
    const value = item[field.name];
    return [field.name, Array.isArray(value) ? value.join(", ") : value ?? ""];
  }));
}

async function openEditPolicyDialog(item) {
  const config = RESOURCE_CONFIG.policies;
  const fields = await friendlyDialogFields("policies");
  resetDialog();
  state.dialogMode = "edit";
  state.dialogResource = "policies";
  state.dialogItem = item;
  state.dialogFieldsConfig = fields;
  dom.dialogEyebrow.textContent = "Edit access rule";
  dom.dialogTitle.textContent = displayText(item.name, "Access rule");
  dom.dialogDescription.append(element("p", {
    text: "Update who can use the application, which computers they may use, and the required safety checks. A live application still needs the exact approved change record.",
  }));
  dom.dialogFields.append(renderDialogFields(fields, { ...policyFormValues(item), rule_template: "standard" }));
  wireAccessRuleTemplate();
  dom.dialogSubmit.textContent = "Save access rule";
  showDialog();
  window.setTimeout(() => dom.dialogFields.querySelector("input, select, textarea")?.focus(), 0);
}

function openEditApplicationDialog(item) {
  const config = RESOURCE_CONFIG.applications;
  const fields = config.fields.map((field) => field.name === "id"
    ? {
        ...field,
        readOnly: true,
        hint: "Immutable shared integration ID. Create a new approved application instead of changing this value.",
      }
    : field);
  resetDialog();
  state.dialogMode = "edit";
  state.dialogResource = "applications";
  state.dialogItem = item;
  state.dialogFieldsConfig = fields;
  dom.dialogEyebrow.textContent = "Edit application connection";
  dom.dialogTitle.textContent = displayText(item.name, "Application");
  dom.dialogDescription.append(element("p", {
    text: "Correct the protected VIP, listener, private backend, and TLS settings. This updates the catalog record only; network enforcement still requires an access rule and commissioned gateway path.",
  }));
  dom.dialogFields.append(renderDialogFields(fields, applicationFormValues(item)));
  dom.dialogSubmit.textContent = "Save application";
  showDialog();
  window.setTimeout(() => dom.dialogFields.querySelector("input, select, textarea")?.focus(), 0);
}

async function openEditDeviceDialog(item) {
  const editableNames = new Set(["external_id", "hostname", "serial_number", "owner_identity_id", "device_group"]);
  const fields = (await friendlyDialogFields("devices"))
    .filter((field) => editableNames.has(field.name))
    .map((field) => field.name === "owner_identity_id"
      ? { ...field, advanced: false, section: "2. Assign ownership and grouping" }
      : field);
  resetDialog();
  state.dialogMode = "edit";
  state.dialogResource = "devices";
  state.dialogItem = item;
  state.dialogFieldsConfig = fields;
  dom.dialogEyebrow.textContent = "Edit computer inventory";
  dom.dialogTitle.textContent = displayText(item.hostname, "Computer");
  dom.dialogDescription.append(
    element("p", {
      text: "Update the inventory name, owner, and group without changing the enrolled certificate or trusted posture evidence.",
    }),
    element("div", {
      className: "inline-alert inline-alert--info",
      text: "Certificate renewal, permanent revocation, quarantine, and retirement remain separate audited safety actions in Manage computer.",
    }),
  );
  dom.dialogFields.append(renderDialogFields(fields, {
    external_id: item.external_id ?? "",
    hostname: item.hostname ?? "",
    serial_number: item.serial_number ?? "",
    owner_identity_id: item.owner_identity_id ?? "",
    device_group: item.device_group ?? "",
  }));
  dom.dialogSubmit.textContent = "Save computer details";
  showDialog();
  window.setTimeout(() => dom.dialogFields.querySelector("input, select, textarea")?.focus(), 0);
}

function detailDisplay(column, item) {
  const value = column.value(item);
  if (column.kind === "datetime") return formatDateTime(value);
  if (column.kind === "boolean") return value ? "Enabled" : "Not enabled";
  if (column.kind === "list") return displayText(value);
  if (column.kind === "assessment") {
    const label = displayText(value?.label, "Not assessed");
    const detail = displayText(value?.detail, "");
    return detail ? `${label} - ${detail}` : label;
  }
  return column.kind === "status" || column.kind === "badge"
    ? humanize(displayText(value))
    : displayText(value);
}

function changeApprovalReviewPanel(item) {
  const readiness = approvalReviewReadiness(item);
  const requester = displayText(item.requested_by_display_name ?? item.requested_by, "Not reported");
  const approver = displayText(item.approved_by_display_name ?? item.approved_by, "Not approved yet");
  const independent = Boolean(item.approved_by) && item.approved_by !== item.requested_by;
  const evidence = String(item.evidence_sha256 ?? "").toLowerCase();
  const evidenceReady = /^[a-f0-9]{64}$/u.test(evidence);
  const rollback = Array.isArray(item.rollback_plan)
    ? item.rollback_plan.map((entry) => displayText(entry?.step, "")).filter(Boolean)
    : [];
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "approval-review-title" } },
    element("div", { className: "integration-card__heading" },
      element("h3", { id: "approval-review-title", text: "Independent approval review" }),
      element("span", { className: `badge badge--${readiness.tone}`, text: readiness.label }),
    ),
    element("p", {
      text: "Compare every item below with the authoritative external ticket before approving. Approval does not apply the change; execution still requires the exact JSON, current version, and open implementation window.",
    }),
    readiness.blockers.length
      ? element("div", { className: "inline-alert inline-alert--danger", role: "status" },
          element("strong", { text: "Do not approve yet" }),
          element("p", { text: `Resolve: ${readiness.blockers.join(", ")}.` }),
        )
      : element("div", { className: "inline-alert inline-alert--info", role: "status", text: "The portal found the required review metadata. A different named administrator must still compare it with the authoritative evidence before approving." }),
    element(
      "dl",
      { className: "detail-grid" },
      element("dt", { text: "Requester" }), element("dd", { text: requester }),
      element("dt", { text: "Approver" }), element("dd", { text: approver }),
      element("dt", { text: "Separation of duties" }), element("dd", { text: independent ? "Different named approver recorded" : "Not yet satisfied" }),
      element("dt", { text: "External ticket" }), element("dd", { text: displayText(item.external_change_id, "Missing") }),
      element("dt", { text: "Evidence SHA-256" }), element("dd", { className: "mono-cell", text: evidenceReady ? evidence : "Missing or invalid" }),
      element("dt", { text: "Implementation starts" }), element("dd", { text: formatDateTime(item.implementation_start) }),
      element("dt", { text: "Implementation ends" }), element("dd", { text: formatDateTime(item.implementation_end) }),
    ),
    element("h4", { text: "Exact version-bound JSON" }),
    element("pre", { className: "code-preview", text: safeJson(item.proposed_change ?? {}) }),
    element("h4", { text: "Rollback steps" }),
    rollback.length
      ? element("ol", {}, rollback.map((step) => element("li", { text: step })))
      : element("p", { className: "field__hint", text: "Review the raw record for a structured rollback object." }),
  );
}

function artifactVerificationPanel(item) {
  const readiness = artifactVerificationReadiness(item);
  const metadata = item.content?.artifact && typeof item.content.artifact === "object" ? item.content.artifact : {};
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "artifact-verification-title" } },
    element("div", { className: "integration-card__heading" },
      element("h3", { id: "artifact-verification-title", text: "Verification before deployment" }),
      element("span", { className: `badge badge--${readiness.tone}`, text: readiness.label }),
    ),
    element("p", {
      text: "This browser checks only that the required verification metadata is present. It does not cryptographically verify the signature, trust the key, consume replay state, approve the change, or deploy the file.",
    }),
    readiness.blockers.length
      ? element("div", { className: "inline-alert inline-alert--danger", role: "status", text: `Do not deploy. Missing or invalid: ${readiness.blockers.join(", ")}.` })
      : null,
    element("dl", { className: "detail-grid" },
      element("dt", { text: "Generation" }), element("dd", { text: displayText(item.generation, "Not reported") }),
      element("dt", { text: "Deployment state" }), element("dd", { text: humanize(displayText(metadata.deployment_state, "Not reported")) }),
      element("dt", { text: "Verify before" }), element("dd", { text: formatDateTime(metadata.valid_until) }),
      element("dt", { text: "Signature format" }), element("dd", { text: displayText(item.signature_algorithm, "Not reported") }),
      element("dt", { text: "Pinned key ID to confirm" }), element("dd", { className: "mono-cell", text: displayText(item.signing_key_id, "Not reported") }),
      element("dt", { text: "SHA-256 to confirm" }), element("dd", { className: "mono-cell", text: displayText(item.sha256, "Not reported") }),
    ),
    element("h4", { text: "Required operator steps" }),
    element("ol", { className: "mini-steps" },
      element("li", { text: "Download the signed JSON and keep it unchanged." }),
      element("li", { text: "Obtain the commissioned public key and expected key ID through the independent trust channel." }),
      element("li", { text: "Run the reference verifier below with a protected persistent high-water state file; continue only after exit status 0." }),
      element("li", { text: "Confirm an open approved change, apply through the target transaction, then test allowed access and direct-backend denial." }),
    ),
    element("pre", {
      className: "code-preview",
      text: "npm --prefix server run verify-artifact -- \\\n  --artifact /secure-input/application-artifact.json \\\n  --public-key /etc/secure-transmission/trust/policy-signing-public.pem \\\n  --expected-key-id <commissioned-key-id> \\\n  --state-file /var/lib/secure-transmission-consumer/high-water.json",
    }),
  );
}

const APPLICATION_TRANSITIONS = Object.freeze({
  draft: ["security_review", "retired"],
  security_review: ["network_review", "draft", "retired"],
  network_review: ["approved", "security_review", "retired"],
  approved: ["published", "network_review", "retired"],
  published: ["suspended", "retired"],
  suspended: ["published", "retired"],
  retired: [],
});

const CHANGE_TRANSITIONS = Object.freeze({
  draft: ["submitted"],
  submitted: ["approved", "rejected"],
  approved: [],
  rejected: [],
  applied: [],
  rolled_back: [],
});

const APPLICATION_TRANSITION_LABELS = Object.freeze({
  draft: "Return to draft",
  security_review: "Send to security review",
  network_review: "Send to network review",
  approved: "Mark review complete",
  published: "Publish application",
  suspended: "Suspend application access",
  retired: "Retire application",
});

const CHANGE_TRANSITION_LABELS = Object.freeze({
  submitted: "Submit for independent review",
  approved: "Approve request",
  rejected: "Reject request",
  applied: "Record as applied",
  rolled_back: "Record rollback",
});

function transitionLabel(resource, status) {
  return (resource === "applications" ? APPLICATION_TRANSITION_LABELS : CHANGE_TRANSITION_LABELS)[status]
    ?? humanize(status);
}

function canonicalUiJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalUiJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalUiJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function matchingApprovedChangeOptions(resource, item, proposedChange) {
  const current = resourceState(resource);
  const id = recordId(item, resource);
  const now = Date.now();
  const expectedType = resource === "applications" ? "application" : "policy";
  if (!id || !proposedChange || !["applications", "policies"].includes(resource)) return [];
  return current.approvedChanges
    .filter((change) => {
      const start = Date.parse(change.implementation_start);
      const end = Date.parse(change.implementation_end);
      return change.status === "approved"
        && change.resource_type === expectedType
        && change.resource_id === id
        && change.approved_by
        && change.approved_by !== change.requested_by
        && /^[a-f0-9]{64}$/u.test(String(change.evidence_sha256 ?? ""))
        && Number.isFinite(start)
        && Number.isFinite(end)
        && start <= now
        && now < end
        && canonicalUiJson(change.proposed_change) === canonicalUiJson(proposedChange);
    })
    .map((change) => ({
      value: recordId(change, "change-requests"),
      label: `${displayText(change.title, "Approved change")} - ${displayText(change.external_change_id, "external evidence attached")} (${String(change.id).slice(0, 8)})`,
    }))
    .filter((option) => option.value);
}

function selectTransitionControl(resource, item, transitions, description) {
  const currentStatus = String(pick(item, "status", "state") ?? "");
  const options = transitions[currentStatus] ?? [];
  const id = recordId(item, resource);
  const version = Number(item.version);
  if (!id || !Number.isInteger(version) || !options.length) return null;

  const selectId = `transition-${resource}`;
  const commentId = `transition-${resource}-comment`;
  const select = element(
    "select",
    { id: selectId },
    options.map((status) => element("option", { value: status, text: transitionLabel(resource, status) })),
  );
  const comment = resource === "change-requests"
    ? element("input", {
        id: commentId,
        type: "text",
        maxLength: 2000,
        placeholder: "Approval or execution note (optional)",
        autocomplete: "off",
      })
    : null;
  const requiresApprovedChange = (target) => resource === "applications"
    && (currentStatus === "published" || target === "published");
  const changeRequestId = `transition-${resource}-change-request`;
  const changeRequestErrorId = `${changeRequestId}-error`;
  const changeRequestHintId = `${changeRequestId}-hint`;
  const changeRequestSuggestionsId = `${changeRequestId}-suggestions`;
  const changeRequestInput = options.some(requiresApprovedChange)
    ? element("input", {
        id: changeRequestId,
        type: "text",
        maxLength: 36,
        autocomplete: "off",
        placeholder: "Choose an exact approved change or enter its ID",
        attributes: { "aria-describedby": `${changeRequestHintId} ${changeRequestErrorId}`, list: changeRequestSuggestionsId },
      })
    : null;
  const changeRequestSuggestions = changeRequestInput ? element("datalist", { id: changeRequestSuggestionsId }) : null;
  const changeRequestLabel = changeRequestInput
    ? element("label", { htmlFor: changeRequestId, text: "Approved change request ID" })
    : null;
  const changeRequestHint = changeRequestInput
    ? element("p", { id: changeRequestHintId, className: "field__hint" })
    : null;
  const changeRequestError = changeRequestInput
    ? element("p", { id: changeRequestErrorId, className: "field__error", hidden: true })
    : null;
  const syncApprovedChangeRequirement = () => {
    if (!changeRequestInput) return;
    const required = requiresApprovedChange(select.value);
    changeRequestInput.required = required;
    changeRequestLabel.textContent = `Approved change request ID${required ? " *" : ""}`;
    changeRequestHint.textContent = required
      ? "Required: choose a friendly exact-match suggestion when available. The server still verifies and consumes the independently approved, in-window change; an exact ID remains available as an advanced fallback."
      : "Required only when publishing or transitioning an application that is currently published.";
    const suggestions = required
      ? matchingApprovedChangeOptions(resource, item, { expected_version: version, status: select.value })
      : [];
    changeRequestSuggestions.replaceChildren(suggestions.map((option) => element("option", { value: option.value, label: option.label })));
    if (!required) {
      changeRequestInput.removeAttribute("aria-invalid");
      changeRequestError.textContent = "";
      changeRequestError.hidden = true;
    }
  };
  select.addEventListener("change", syncApprovedChangeRequirement);
  syncApprovedChangeRequirement();
  const submit = button(transitionLabel(resource, select.value), {
    className: "button button--primary",
  });
  select.addEventListener("change", () => {
    submit.textContent = transitionLabel(resource, select.value);
  });
  submit.addEventListener("click", async () => {
    const target = select.value;
    const needsChangeRequest = requiresApprovedChange(target);
    if (needsChangeRequest && !UUID_PATTERN.test(changeRequestInput?.value.trim() ?? "")) {
      changeRequestInput.setAttribute("aria-invalid", "true");
      changeRequestError.textContent = "Enter the UUID of the independently approved application change request.";
      changeRequestError.hidden = false;
      dom.dialogError.textContent = "An approved change request is required for this protected transition.";
      dom.dialogError.hidden = false;
      changeRequestInput.focus();
      return;
    }
    if (changeRequestInput) {
      changeRequestInput.removeAttribute("aria-invalid");
      changeRequestError.textContent = "";
      changeRequestError.hidden = true;
    }
    if (needsChangeRequest || target === "retired" || target === "rejected" || target === "rolled_back") {
      const confirmation = needsChangeRequest
        ? `Confirm transition to ${humanize(target)} using the referenced approved change request? The approval may be consumed and this action is audited.`
        : `Confirm transition to ${humanize(target)}? This action is audited.`;
      const confirmed = window.confirm(confirmation);
      if (!confirmed) return;
    }
    const payload = { expected_version: version, status: target };
    if (comment?.value.trim()) payload.approval_comment = comment.value.trim();
    if (needsChangeRequest) payload.change_request_id = changeRequestInput.value.trim();
    const path = resource === "change-requests"
      ? itemPath(resource, id, "transition")
      : itemPath(resource, id);
    const request = resource === "change-requests"
      ? () => client.create(path, payload)
      : () => client.update(path, payload);
    await runRecordAction(submit, request, resource, `${humanize(resource === "change-requests" ? "change request" : "application")} moved to ${humanize(target)}.`);
  });

  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": `transition-title-${resource}` } },
    element("h3", { id: `transition-title-${resource}`, text: resource === "change-requests" ? "Review decision" : "Application state and retirement" }),
    element("p", { text: description }),
    element(
      "div",
      { className: "transition-box__controls" },
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: selectId, text: "Next state" }),
        select,
      ),
      comment
        ? element(
            "div",
            { className: "field" },
            element("label", { htmlFor: commentId, text: "Review note" }),
            comment,
          )
        : null,
      changeRequestInput
        ? element(
            "div",
            { className: "field" },
            changeRequestLabel,
            changeRequestInput,
            changeRequestSuggestions,
            changeRequestHint,
            changeRequestError,
          )
        : null,
      submit,
    ),
  );
}

function singleRecordAction(resource, item, options) {
  const id = recordId(item, resource);
  const version = Number(item.version);
  if (!id || !Number.isInteger(version) || !options.visible) return null;
  const changeRequestInputId = `record-action-${resource}-change-request`;
  const changeRequestHintId = `${changeRequestInputId}-hint`;
  const changeRequestErrorId = `${changeRequestInputId}-error`;
  const changeRequestSuggestionsId = `${changeRequestInputId}-suggestions`;
  const changeRequestInput = options.changeRequest
    ? element("input", {
        id: changeRequestInputId,
        type: "text",
        maxLength: 36,
        autocomplete: "off",
        placeholder: "Choose an exact approved change or enter its ID",
        attributes: { "aria-describedby": `${changeRequestHintId} ${changeRequestErrorId}`, list: changeRequestSuggestionsId },
      })
    : null;
  const changeRequestSuggestions = changeRequestInput
    ? element(
        "datalist",
        { id: changeRequestSuggestionsId },
        matchingApprovedChangeOptions(resource, item, { expected_version: version, ...options.payload })
          .map((option) => element("option", { value: option.value, label: option.label })),
      )
    : null;
  const changeRequestError = changeRequestInput
    ? element("p", { id: changeRequestErrorId, className: "field__error", hidden: true })
    : null;
  const action = button(options.label, {
    className: options.danger ? "button button--danger" : "button button--primary",
  });
  action.addEventListener("click", async () => {
    const approvedChangeId = changeRequestInput?.value.trim() ?? "";
    if (approvedChangeId && !UUID_PATTERN.test(approvedChangeId)) {
      changeRequestInput.setAttribute("aria-invalid", "true");
      changeRequestError.textContent = "Enter a valid approved change request UUID.";
      changeRequestError.hidden = false;
      dom.dialogError.textContent = "Correct the approved change request ID before continuing.";
      dom.dialogError.hidden = false;
      changeRequestInput.focus();
      return;
    }
    if (changeRequestInput) {
      changeRequestInput.removeAttribute("aria-invalid");
      changeRequestError.textContent = "";
      changeRequestError.hidden = true;
    }
    if (options.confirm && !window.confirm(options.confirm)) return;
    const actionPayload = { expected_version: version, ...options.payload };
    if (approvedChangeId) actionPayload.change_request_id = approvedChangeId;
    await runRecordAction(
      action,
      () => client.update(itemPath(resource, id), actionPayload),
      resource,
      options.success,
    );
  });
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": `record-action-${resource}` } },
    element("h3", { id: `record-action-${resource}`, text: options.title }),
    element("p", { text: options.description }),
    changeRequestInput
      ? element(
          "div",
          { className: "field" },
          element("label", { htmlFor: changeRequestInputId, text: "Approved exact change (required for a live application)" }),
          changeRequestInput,
          changeRequestSuggestions,
          element("p", {
            id: changeRequestHintId,
            className: "field__hint",
            text: "Required by the server when this rule belongs to a published or suspended application. Choose a friendly exact-match suggestion when available; the approved policy change must match this edit byte-for-meaning, version, evidence, approver, and open window.",
          }),
          changeRequestError,
        )
      : null,
    action,
  );
}

function deviceControlActions(item) {
  const resource = "devices";
  const id = recordId(item, resource);
  const version = Number(item.version);
  const currentStatus = String(item.status ?? "");
  const certificateRevoked = item.certificate_status === "revoked" || Boolean(item.certificate_revoked_at);
  if (!id || !Number.isInteger(version)) return null;

  const actions = [
    {
      value: "active",
      label: "Activate registered computer",
      visible: currentStatus !== "active" && !certificateRevoked,
      payload: {
        status: "active",
        posture_state: "compliant",
      },
      confirmation: "Activate this registered computer using its current, valid certificate? This does not issue or repair a certificate.",
      success: "Computer activated with its existing certificate.",
    },
    {
      value: "quarantined",
      label: "Quarantine temporarily (certificate unchanged)",
      visible: currentStatus !== "quarantined",
      payload: {
        status: "quarantined",
        posture_state: "unknown",
      },
      confirmation: "Temporarily quarantine this computer? Access and active sessions will be blocked, but its certificate will not be revoked or added to the CRL.",
      success: "Computer quarantined. Its certificate remains unchanged.",
    },
    {
      value: "lost",
      label: "Block as lost (certificate unchanged)",
      visible: currentStatus !== "lost",
      payload: {
        status: "lost",
        posture_state: "noncompliant",
      },
      confirmation: "Block this computer as lost? Access and active sessions will be denied, but this action alone does not revoke its certificate.",
      success: "Computer marked as lost and blocked. Its certificate remains unchanged.",
    },
    {
      value: "security-revoke",
      label: "Permanently revoke certificate and block",
      visible: !certificateRevoked,
      endpoint: itemPath(resource, id, "revoke"),
      payload: { reason: "administrator_requested" },
      confirmation: "Permanently revoke this computer certificate, record its serial for CA-signed CRL publication, terminate its active tunnels, and require re-enrollment? This cannot be undone.",
      success: "Certificate permanently revoked. The computer must be re-enrolled before it can reconnect.",
    },
    {
      value: "retired",
      label: "Retire record only (certificate unchanged)",
      visible: currentStatus !== "retired",
      payload: {
        status: "retired",
      },
      confirmation: "Retire this registry record? Access and active sessions will be blocked, but its certificate will remain unchanged. Use permanent revocation first if the credential must never be reused.",
      success: "Computer record retired. Its certificate remains unchanged.",
    },
  ].filter((action) => action.visible);
  const revocationNotice = certificateRevoked
    ? element("div", {
        className: "inline-alert inline-alert--danger",
        role: "status",
        text: "This certificate is permanently revoked and cannot be approved or made valid again. Re-enroll the computer with a new key and certificate before restoring access.",
      })
    : null;
  if (!actions.length) return revocationNotice;

  const selectId = "device-control-action";
  const select = element(
    "select",
    { id: selectId },
    actions.map((action) => element("option", { value: action.value, text: action.label })),
  );
  const apply = button("Apply device control", { className: "button button--primary" });
  apply.addEventListener("click", async () => {
    const selected = actions.find((action) => action.value === select.value);
    if (!selected || !window.confirm(selected.confirmation)) return;
    await runRecordAction(
      apply,
      () => selected.endpoint
        ? client.create(selected.endpoint, { expected_version: version, ...selected.payload })
        : client.update(itemPath(resource, id), { expected_version: version, ...selected.payload }),
      resource,
      selected.success,
    );
  });

  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "device-control-title" } },
    element("h3", { id: "device-control-title", text: "Administrator device control" }),
    element("p", {
      text: "Temporary state changes block access without changing the certificate. Permanent revocation is a separate audited action that also revokes the tunnel credential and records the certificate serial for CA-signed CRL publication.",
    }),
    revocationNotice,
    element(
      "div",
      { className: "transition-box__controls" },
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: selectId, text: "Access state" }),
        select,
      ),
      apply,
    ),
  );
}

function gatewayControlActions(item) {
  const resource = "gateways";
  const id = recordId(item, resource);
  const runtime = item.runtime && typeof item.runtime === "object" ? item.runtime : null;
  const controlVersion = Number(runtime?.control_version ?? 0);
  const currentState = String(runtime?.desired_state ?? "unseen");
  if (!id || !Number.isSafeInteger(controlVersion) || controlVersion < 0) return null;

  const actions = [
    {
      value: "active",
      label: "Activate gateway",
      confirmation: "Allow this gateway to advertise readiness and receive newly issued tunnel assertions?",
      success: "Gateway activated. It remains unavailable until a fresh firewall-confirmed readiness lease arrives.",
    },
    {
      value: "draining",
      label: "Drain gateway",
      confirmation: "Drain this gateway? New assertions will stop immediately while existing sessions may finish normally.",
      success: "Gateway is draining and no longer accepts new assertions.",
    },
    {
      value: "disabled",
      label: "Disable and revoke sessions",
      confirmation: "Disable this gateway and terminate all of its active tunnel sessions? This action is audited and requires clients to reconnect elsewhere.",
      success: "Gateway disabled and its active tunnel sessions were revoked.",
    },
  ].filter((action) => action.value !== currentState);
  if (!actions.length) return null;

  const selectId = `gateway-control-${id.replace(/[^A-Za-z0-9_-]/g, "-")}`;
  const select = element(
    "select",
    { id: selectId },
    actions.map((action) => element("option", { value: action.value, text: action.label })),
  );
  const apply = button("Apply gateway control", { className: "button button--primary" });
  apply.addEventListener("click", async () => {
    const selected = actions.find((action) => action.value === select.value);
    if (!selected || !window.confirm(selected.confirmation)) return;
    await runRecordAction(
      apply,
      () => client.update(itemPath(resource, id), {
        desired_state: selected.value,
        expected_control_version: controlVersion,
      }),
      resource,
      selected.success,
    );
  });

  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": `gateway-control-title-${selectId}` } },
    element("h3", { id: `gateway-control-title-${selectId}`, text: "Administrator gateway control" }),
    element("p", {
      text: "A gateway is selectable only while active, below commissioned capacity, and reporting a fresh exact firewall generation. Drain is graceful; disable also revokes active sessions.",
    }),
    element(
      "div",
      { className: "transition-box__controls" },
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: selectId, text: "Desired state" }),
        select,
      ),
      apply,
    ),
  );
}

function recordActionControls(resource, item) {
  if (resource === "applications") {
    const lifecycle = selectTransitionControl(
      resource,
      item,
      APPLICATION_TRANSITIONS,
      "Only the next permitted lifecycle states are shown. Publication also requires an independently approved change request.",
    );
    const editable = !["published", "suspended", "retired"].includes(String(item.status ?? ""))
      && Array.isArray(item.backends)
      && item.backends.length === 1;
    const edit = editable
      ? element(
          "section",
          { className: "transition-box", attributes: { "aria-labelledby": "application-edit-title" } },
          element("h3", { id: "application-edit-title", text: "Application connection" }),
          element("p", {
            text: "Edit this review-stage record without re-entering its record ID. People and computer choices belong in Access rules, not application details.",
          }),
          button("Edit application", {
            className: "button button--primary",
            on: { click: () => openEditApplicationDialog(item) },
          }),
        )
      : null;
    return element("div", {}, edit, lifecycle);
  }
  if (resource === "change-requests") {
    return selectTransitionControl(
      resource,
      item,
      CHANGE_TRANSITIONS,
      "The server enforces named approval, optimistic concurrency, and separation of duties for every transition.",
    );
  }
  if (resource === "devices") {
    const edit = element(
      "section",
      { className: "transition-box", attributes: { "aria-labelledby": "device-edit-title" } },
      element("h3", { id: "device-edit-title", text: "Computer inventory details" }),
      element("p", {
        text: "Correct the computer name, asset ID, serial number, named owner, or group. Certificate and posture evidence cannot be changed through this inventory form.",
      }),
      button("Edit computer details", {
        className: "button button--primary",
        on: { click: () => openEditDeviceDialog(item) },
      }),
    );
    return element("div", {}, edit, deviceControlActions(item));
  }
  if (resource === "gateways") {
    return gatewayControlActions(item);
  }
  if (resource === "connections") {
    return secureConnectionControlActions(item);
  }
  if (resource === "identities") {
    return identityControlActions(item);
  }
  if (resource === "policies") {
    const enforcement = singleRecordAction(resource, item, {
      visible: typeof item.enabled === "boolean",
      label: item.enabled ? "Turn off rule" : "Turn on rule",
      danger: item.enabled,
      title: "Access rule state",
      description: "Rule changes are concurrency-safe and recorded in the tamper-evident activity history.",
      changeRequest: true,
      confirm: item.enabled ? "Turn off this access rule? Access decisions may change immediately." : "Turn on this access rule? Access decisions may change immediately.",
      payload: { enabled: !item.enabled },
      success: item.enabled ? "Access rule turned off." : "Access rule turned on.",
    });
    const edit = element(
      "section",
      { className: "transition-box", attributes: { "aria-labelledby": "policy-edit-title" } },
      element("h3", { id: "policy-edit-title", text: "Access rule definition" }),
      element("p", {
        text: "Edit people, computers, health checks, verification, and session duration. Advanced network controls remain available when needed; live edits require an approved exact change.",
      }),
      button("Edit access rule", {
        className: "button button--primary",
        on: { click: () => openEditPolicyDialog(item) },
      }),
    );
    return element("div", {}, edit, enforcement);
  }
  return null;
}

function secureConnectionControlActions(item) {
  const resource = "connections";
  const id = recordId(item, resource);
  if (!id || item.status !== "active") return null;

  const endConnection = button("End connection", { className: "button button--danger" });
  endConnection.addEventListener("click", async () => {
    if (!window.confirm("End this secure connection now? The gateway will receive a durable tunnel-session revocation and the computer must reconnect to create a new tunnel. This does not revoke its signed-in session.")) return;
    await runRecordAction(
      endConnection,
      () => client.create(itemPath(resource, id, "terminate"), { reason: "administrator_requested" }),
      resource,
      "Secure connection ended. The computer must reconnect to create a new tunnel; its signed-in session was not revoked.",
    );
  });

  const safeId = String(id).replace(/[^A-Za-z0-9_-]/g, "-");
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": `connection-control-title-${safeId}` } },
    element("h3", { id: `connection-control-title-${safeId}`, text: "Connection control" }),
    element("p", {
      text: "Use this only when a computer is lost, its fingerprint changes unexpectedly, or access must stop immediately. The action is MFA-protected and recorded in Activity history.",
    }),
    endConnection,
  );
}

function applicationProtectionStatusPanel(item) {
  const status = applicationProtectionStatus(item);
  const applicationId = recordId(item, "applications");
  return element(
    "section",
    {
      className: "transition-box",
      attributes: { "aria-labelledby": "application-protection-status-title" },
    },
    element("h3", { id: "application-protection-status-title", text: status.title }),
    element("p", { text: status.summary }),
    element("p", { className: "field__hint", text: status.guidance }),
    applicationId
      ? button("Create access rule", {
          className: "button button--primary",
          on: {
            click: () => openCreateDialog("policies", applicationPolicyDraftValues(item)),
          },
        })
      : null,
  );
}

function identityControlActions(item) {
  const resource = "identities";
  const id = recordId(item, resource);
  const version = Number(item.version);
  if (!id || !Number.isInteger(version)) return null;

  const active = item.status === "active";
  const isCurrentIdentity = id === state.user?.id;
  const statusControl = singleRecordAction(resource, item, {
    visible: ["active", "disabled"].includes(item.status),
    label: active ? "Disable identity" : "Reactivate identity",
    danger: active,
    title: "Identity access state",
    description: isCurrentIdentity
      ? "This is your current identity. Disabling it revokes active sessions, including this one."
      : "Disabling an identity revokes its active sessions; reactivation does not restore old sessions.",
    confirm: active ? "Disable this identity and revoke its active sessions? This action is audited." : "Reactivate this identity?",
    payload: { status: active ? "disabled" : "active" },
    success: active ? "Identity disabled and sessions revoked." : "Identity reactivated.",
  });

  if (item.kind !== "user") return statusControl;

  const passwordId = `identity-password-${id}`;
  const confirmationId = `identity-password-confirmation-${id}`;
  const errorId = `identity-password-error-${id}`;
  const password = element("input", {
    id: passwordId,
    type: "password",
    minLength: 15,
    maxLength: 256,
    autocomplete: "new-password",
    attributes: { "aria-describedby": errorId },
  });
  const confirmation = element("input", {
    id: confirmationId,
    type: "password",
    minLength: 15,
    maxLength: 256,
    autocomplete: "new-password",
    attributes: { "aria-describedby": errorId },
  });
  const error = element("p", {
    id: errorId,
    className: "field__error",
    hidden: true,
  });
  const reset = button("Reset local password", {
    className: "button button--danger",
  });

  reset.addEventListener("click", async () => {
    error.textContent = "";
    error.hidden = true;
    password.removeAttribute("aria-invalid");
    confirmation.removeAttribute("aria-invalid");
    if (password.value.length < 15) {
      password.setAttribute("aria-invalid", "true");
      error.textContent = "The new password must contain at least 15 characters.";
      error.hidden = false;
      password.focus();
      return;
    }
    if (password.value !== confirmation.value) {
      confirmation.setAttribute("aria-invalid", "true");
      error.textContent = "The password confirmation does not match.";
      error.hidden = false;
      confirmation.focus();
      return;
    }
    if (!window.confirm("Reset this local test user's password and revoke all of their active sessions? This action is audited.")) {
      return;
    }
    await runRecordAction(
      reset,
      () => client.update(itemPath(resource, id), {
        expected_version: version,
        password: password.value,
      }),
      resource,
      "Local password reset and active sessions revoked.",
    );
  });

  const passwordControl = element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": `identity-password-title-${id}` } },
    element("h3", { id: `identity-password-title-${id}`, text: "Local test password" }),
    element("p", {
      text: "Use this only for the built-in test identity store. Production password lifecycle belongs to the authoritative IdP.",
    }),
    element(
      "div",
      { className: "transition-box__controls" },
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: passwordId, text: "New password" }),
        password,
      ),
      element(
        "div",
        { className: "field" },
        element("label", { htmlFor: confirmationId, text: "Confirm new password" }),
        confirmation,
        error,
      ),
      reset,
    ),
  );

  return element("div", {}, statusControl, passwordControl);
}

async function runRecordAction(control, request, resource, successMessage) {
  control.disabled = true;
  dom.dialogError.textContent = "";
  dom.dialogError.hidden = true;
  try {
    await request();
    closeDialog();
    notify(successMessage);
    announce(successMessage);
    await loadResource(resource, true);
  } catch (error) {
    if (error.status === 401) return;
    dom.dialogError.textContent = errorMessage(error);
    dom.dialogError.hidden = false;
  } finally {
    control.disabled = false;
  }
}

function openDetailDialog(resource, item) {
  const config = RESOURCE_CONFIG[resource];
  resetDialog();
  state.dialogMode = "view";
  state.dialogResource = resource;
  state.dialogItem = item;
  dom.dialogEyebrow.textContent = `Read-only ${config.singular}`;
  dom.dialogTitle.textContent = displayText(config.columns[0].value(item), humanize(config.singular));
  dom.dialogDescription.append(element("p", { text: "Review the normalized record returned by the local administration API." }));

  const detailNodes = [];
  for (const column of config.columns) {
    detailNodes.push(element("dt", { text: column.label }));
    detailNodes.push(element("dd", { text: detailDisplay(column, item) }));
  }
  const id = recordId(item, resource);
  if (id) {
    detailNodes.unshift(element("dd", { className: "mono-cell", text: id }));
    detailNodes.unshift(element("dt", { text: "Record ID" }));
  }
  const postureTelemetry = resource === "devices" ? devicePostureTelemetryPanel(item) : null;
  dom.dialogFields.append(
    element("dl", { className: "detail-grid" }, detailNodes),
    resource === "applications" ? applicationProtectionStatusPanel(item) : null,
    resource === "devices" ? deviceSafetyPanel(item) : null,
    postureTelemetry,
    resource === "change-requests" ? changeApprovalReviewPanel(item) : null,
    resource === "artifacts" ? artifactVerificationPanel(item) : null,
    recordActionControls(resource, item),
    element("h3", { className: "detail-section-title", text: "Raw API record" }),
    element("pre", { className: "code-preview", text: safeJson(item).slice(0, 100_000) }),
  );
  dom.dialogSubmit.hidden = true;
  dom.dialogCancel.textContent = "Close";
  showDialog();
  if (postureTelemetry) loadDevicePostureTelemetry(item, postureTelemetry);
  window.setTimeout(() => dom.dialogClose.focus(), 0);
}

function devicePostureTelemetryPanel(item) {
  const deviceId = recordId(item, "devices");
  return element(
    "section",
    {
      className: "transition-box",
      dataset: { deviceId },
      attributes: { "aria-labelledby": `device-posture-telemetry-title-${deviceId}` },
    },
    element("div", { className: "integration-card__heading" },
      element("h3", { id: `device-posture-telemetry-title-${deviceId}`, text: "Live fingerprint and posture reports" }),
      element("span", { className: "badge badge--neutral", text: "Loading" }),
    ),
    element("p", {
      text: "Loading certificate-authenticated check-ins and findings. This evidence uses hashes and keyed hashes; it does not upload raw hardware serials, IP addresses, MAC addresses, TPM keys, or secrets.",
    }),
  );
}

async function loadDevicePostureTelemetry(item, panel) {
  const deviceId = recordId(item, "devices");
  if (!deviceId) return;
  try {
    const [reports, findings] = await Promise.all([
      client.collection(devicePostureReportsPath(deviceId), { page: 1, page_size: 1 }),
      client.collection(devicePostureFindingsPath(deviceId), { page: 1, page_size: 25, status: "open" }),
    ]);
    if (!panel.isConnected || panel.dataset.deviceId !== deviceId || state.dialogItem !== item) return;
    const latest = reports.items[0] ?? null;
    const tone = latest?.assessment === "quarantine"
      ? "danger"
      : latest?.assessment === "review"
        ? "warning"
        : latest
          ? "success"
          : "neutral";
    const label = latest
      ? latest.assessment === "quarantine"
        ? "Automatically quarantined"
        : latest.assessment === "review"
          ? "Review needed"
          : "No drift detected"
      : "No report received";
    const refresh = button("Reload reports", {
      className: "button button--secondary",
      on: { click: () => loadDevicePostureTelemetry(item, panel) },
    });
    panel.replaceChildren(
      element("div", { className: "integration-card__heading" },
        element("h3", { id: `device-posture-telemetry-title-${deviceId}`, text: "Live fingerprint and posture reports" }),
        element("span", { className: `badge badge--${tone}`, text: label }),
      ),
      latest
        ? element("p", {
            text: `Latest generation ${latest.generation} was observed ${formatDateTime(latest.observed_at)}. ${findings.total} open finding${findings.total === 1 ? "" : "s"}. Activity correlation: ${displayText(latest.correlation_id, "not available")}.`,
          })
        : element("p", {
            text: "No certificate-authenticated posture check-in has been accepted. Keep posture Unknown until the commissioned client collector reports generation 1.",
          }),
      element("p", {
        className: "field__hint",
        text: "mTLS proves which enrolled certificate submitted the report; this demo does not claim a universal hardware identity or a remotely verified live TPM quote. Acknowledging a finding never restores access.",
      }),
      findings.items.length
        ? element("ul", { className: "device-safety-findings" }, findings.items.map((finding) => devicePostureFindingItem(item, panel, finding)))
        : latest
          ? element("p", { className: "field__hint", text: "There are no open findings for the latest report history." })
          : null,
      refresh,
    );
  } catch (error) {
    if (!panel.isConnected || panel.dataset.deviceId !== deviceId || state.dialogItem !== item) return;
    panel.replaceChildren(
      element("div", { className: "integration-card__heading" },
        element("h3", { id: `device-posture-telemetry-title-${deviceId}`, text: "Live fingerprint and posture reports" }),
        element("span", { className: "badge badge--danger", text: "Unavailable" }),
      ),
      element("p", { text: errorMessage(error) }),
      button("Try again", { className: "button button--secondary", on: { click: () => loadDevicePostureTelemetry(item, panel) } }),
    );
  }
}

function devicePostureFindingItem(item, panel, finding) {
  const deviceId = recordId(item, "devices");
  const inputId = `posture-note-${finding.id}`;
  const errorId = `posture-note-error-${finding.id}`;
  const note = element("input", {
    id: inputId,
    type: "text",
    minLength: 3,
    maxLength: 500,
    placeholder: "Ticket or concise review result",
    attributes: { "aria-describedby": errorId },
  });
  const error = element("p", { id: errorId, className: "field__error", hidden: true });
  const acknowledge = button("Acknowledge review", { className: "button button--secondary" });
  acknowledge.addEventListener("click", async () => {
    const reviewNote = note.value.trim();
    error.hidden = true;
    note.removeAttribute("aria-invalid");
    if (reviewNote.length < 3) {
      note.setAttribute("aria-invalid", "true");
      error.textContent = "Enter a short review note or ticket reference.";
      error.hidden = false;
      note.focus();
      return;
    }
    if (
      finding.re_enrollment_required
      && !window.confirm("Record this finding as reviewed? This will not reactivate the computer. Governed re-enrollment is still required before access can be restored.")
    ) return;
    acknowledge.disabled = true;
    try {
      await client.create(devicePostureFindingAcknowledgementPath(deviceId, finding.id), {
        expected_version: finding.version,
        note: reviewNote,
      });
      notify("Posture finding acknowledged. Computer access state was not changed.");
      await loadDevicePostureTelemetry(item, panel);
    } catch (requestError) {
      if (requestError.status !== 401) {
        error.textContent = errorMessage(requestError);
        error.hidden = false;
      }
    } finally {
      acknowledge.disabled = false;
    }
  });
  const severityTone = ["critical", "high"].includes(finding.severity)
    ? "danger"
    : finding.severity === "warning"
      ? "warning"
      : "neutral";
  return element(
    "li",
    {},
    element("div", { className: "integration-card__heading" },
      element("strong", { text: displayText(finding.title, humanize(finding.code)) }),
      element("span", { className: `badge badge--${severityTone}`, text: humanize(finding.severity) }),
    ),
    element("span", { text: displayText(finding.guidance, "Review this change before restoring access.") }),
    finding.re_enrollment_required
      ? element("span", { className: "field__hint", text: "Re-enrollment required. Acknowledgement is not an override." })
      : null,
    element(
      "div",
      { className: "transition-box__controls posture-finding-controls" },
      element("div", { className: "field" }, element("label", { htmlFor: inputId, text: "Review note" }), note, error),
      acknowledge,
    ),
  );
}

function deviceSafetyPanel(item) {
  const assessment = deviceSafetyAssessment(item);
  return element(
    "section",
    { className: "transition-box", attributes: { "aria-labelledby": "device-safety-title" } },
    element("div", { className: "integration-card__heading" },
      element("h3", { id: "device-safety-title", text: "Automatic safety check" }),
      element("span", { className: `badge badge--${assessment.tone}`, text: assessment.title }),
    ),
    element("p", { text: assessment.summary }),
    assessment.findings.length
      ? element("ul", { className: "device-safety-findings" }, assessment.findings.map((finding) => element(
          "li",
          {},
          element("strong", { text: finding.title }),
          element("span", { text: finding.guidance }),
        )))
      : element("p", { className: "field__hint", text: "The stored lifecycle, posture, certificate, fingerprint inputs, and last report are current." }),
  );
}

function clearDialogValidation() {
  dom.dialogError.textContent = "";
  dom.dialogError.hidden = true;
  for (const control of dom.dialogFields.querySelectorAll("input, select, textarea")) {
    control.removeAttribute("aria-invalid");
  }
  for (const error of dom.dialogFields.querySelectorAll(".field__error")) {
    error.textContent = "";
    error.hidden = true;
  }
}

function showDialogFieldErrors(errors) {
  let first = null;
  for (const [name, message] of errors) {
    const control = dom.dialogFields.querySelector(`[name="${CSS.escape(name)}"]`);
    const error = document.querySelector(`#dialog-field-${CSS.escape(name)}-error`);
    if (!control || !error) continue;
    control.closest("details")?.setAttribute("open", "");
    control.setAttribute("aria-invalid", "true");
    error.textContent = message;
    error.hidden = false;
    first ??= control;
  }
  first?.focus();
}

async function submitResourceDialog(event) {
  event.preventDefault();
  if (!["create", "edit"].includes(state.dialogMode) || !state.dialogResource) return;
  const resource = state.dialogResource;
  const config = RESOURCE_CONFIG[resource];
  const editing = state.dialogMode === "edit";
  const editedItem = state.dialogItem;
  clearDialogValidation();
  const formData = new FormData(dom.dialogForm);
  const fields = state.dialogFieldsConfig ?? config.fields;
  const errors = validateFormFields(fields, formData);
  if (errors.size) {
    showDialogFieldErrors(errors);
    dom.dialogError.textContent = "Correct the highlighted values before continuing.";
    dom.dialogError.hidden = false;
    return;
  }

  dom.dialogSubmit.disabled = true;
  const originalLabel = dom.dialogSubmit.textContent;
  dom.dialogSubmit.textContent = "Submitting...";
  try {
    const payload = editing && typeof config.toUpdatePayload === "function"
      ? config.toUpdatePayload(formData, editedItem)
      : config.toPayload(formData);
    let created;
    if (editing) {
      const id = recordId(editedItem, resource);
      const version = Number(editedItem?.version);
      if (!id || !Number.isInteger(version)) {
        throw new ApiError("The record changed or no longer has a valid version.", { code: "invalid_record_version" });
      }
      created = await client.update(itemPath(resource, id), { ...payload, expected_version: version });
    } else if (resource === "artifacts") {
      created = await client.create(applicationArtifactsPath(payload.application_id));
      resourceState(resource).filters.application_id = payload.application_id;
    } else {
      created = await client.create(endpointFor(resource), payload);
    }
    const enrollment = resource === "identities" ? created?.mfa_enrollment : null;
    if (
      enrollment
      && typeof enrollment.qr_code_data_uri === "string"
      && enrollment.qr_code_data_uri.startsWith("data:image/svg+xml;base64,")
    ) {
      state.dialogMode = "view";
      dom.dialogEyebrow.textContent = "One-time MFA enrollment";
      dom.dialogTitle.textContent = "Scan with Google Authenticator";
      clear(dom.dialogDescription).append(
        element("p", {
          text: "Give this QR code to the named user over an approved channel. It is shown only in this response and cannot be retrieved later.",
        }),
      );
      clear(dom.dialogFields).append(
        element(
          "div",
          { className: "mfa-enrollment" },
          element("img", {
            src: enrollment.qr_code_data_uri,
            alt: `TOTP enrollment QR code for ${created.username ?? "the new user"}`,
            width: 256,
            height: 256,
          }),
          element("p", {
            className: "field__hint",
            text: "After scanning, the user signs in with their username, password, and current 6-digit code.",
          }),
          typeof enrollment.otpauth_uri === "string" && enrollment.otpauth_uri.startsWith("otpauth://")
            ? element(
                "div",
                { className: "field field--wide" },
                element("label", { htmlFor: "mfa-enrollment-uri", text: "Manual setup URI" }),
                element("textarea", {
                  id: "mfa-enrollment-uri",
                  readOnly: true,
                  rows: 3,
                  value: enrollment.otpauth_uri,
                  attributes: { "aria-describedby": "mfa-enrollment-uri-hint" },
                }),
                element("p", {
                  id: "mfa-enrollment-uri-hint",
                  className: "field__hint",
                  text: "Use only if QR scanning fails. Treat this URI like a one-time MFA secret and do not store it in tickets or chat.",
                }),
              )
            : null,
        ),
      );
      dom.dialogSubmit.hidden = true;
      dom.dialogCancel.textContent = "Done";
      notify("Identity created. Complete the one-time MFA handoff.");
      announce("Identity created. A one-time MFA QR code is ready.");
    } else {
      const message = editing
        ? `${humanize(config.singular)} updated successfully.`
        : `${humanize(config.singular)} submitted successfully.`;
      closeDialog();
      notify(message);
      announce(message);
    }
    const current = resourceState(resource);
    current.filters.page = 1;
    await loadResource(resource, true);
  } catch (error) {
    if (error.status === 401) return;
    dom.dialogError.textContent = errorMessage(error);
    dom.dialogError.hidden = false;
  } finally {
    for (const secretField of dom.dialogFields.querySelectorAll('input[type="password"]')) {
      secretField.value = "";
    }
    dom.dialogSubmit.disabled = false;
    dom.dialogSubmit.textContent = originalLabel;
  }
}

async function downloadArtifact(item) {
  const id = recordId(item, "artifacts");
  if (!id) {
    notify("This artifact has no downloadable record identifier.", "danger");
    return;
  }
  try {
    announce("Preparing artifact download.");
    const blob = new Blob([`${safeJson(item)}\n`], { type: "application/json" });
    const generation = Number.isSafeInteger(Number(item.generation)) ? `-generation-${Number(item.generation)}` : "";
    const applicationName = displayText(item.application_display_name, "application")
      .replace(/\s+\([0-9a-f]{8}\)$/iu, "")
      .replace(/[^a-zA-Z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 80) || "application";
    const safeId = id.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64);
    const fileName = `secure-transmission-${applicationName}${generation}-${safeId}.json`;
    const objectUrl = URL.createObjectURL(blob);
    const link = element("a", { href: objectUrl, download: fileName, className: "sr-only", text: "Download artifact" });
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    notify("Signed JSON downloaded. Run the independent verifier before approval or deployment.");
    announce("Signed configuration JSON downloaded. Verification is still required before deployment.");
  } catch (error) {
    if (error.status === 401) return;
    notify(errorMessage(error), "danger");
  }
}

async function handleLogin(event) {
  event.preventDefault();
  setLoginError();
  if (!validateLogin()) return;
  setLoginBusy(true);
  try {
    const loginPayload = await client.login(
      dom.username.value.trim(),
      dom.password.value,
      dom.mfaCode.value.trim(),
    );
    const sessionPayload = loginPayload?.user ? loginPayload : await client.me();
    dom.password.value = "";
    dom.mfaCode.value = "";
    showAuthenticated(sessionPayload);
    announce("Signed in to Secure Transmission administration.");
  } catch (error) {
    const code = String(error.code ?? "").toUpperCase();
    if (code === "MFA_REQUIRED") {
      setLoginError("Additional verification is required. Enter the current authenticator code and try again.");
      dom.mfaCode.focus();
    } else if (error.status === 401 || error.status === 403) {
      setLoginError("Sign-in failed. Check your credentials and verification code, then try again.");
      dom.password.focus();
      dom.password.select();
    } else {
      setLoginError(errorMessage(error));
    }
  } finally {
    setLoginBusy(false);
  }
}

async function handleLogout() {
  dom.logout.disabled = true;
  try {
    await client.logout();
  } catch (error) {
    if (error.status !== 401) notify("The server could not confirm sign-out; the local session view was cleared.", "danger");
  } finally {
    dom.logout.disabled = false;
    dom.password.value = "";
    dom.mfaCode.value = "";
    showUnauthenticated("You have signed out.");
  }
}

function bindEvents() {
  dom.loginForm.addEventListener("submit", handleLogin);
  dom.logout.addEventListener("click", handleLogout);
  dom.help.addEventListener("click", () => openTutorial(tutorialStepForRoute(state.route)));
  dom.tutorialClose.addEventListener("click", closeTutorial);
  dom.tutorialPrevious.addEventListener("click", () => {
    if (state.tutorialStep > 0) state.tutorialStep -= 1;
    paintTutorial();
  });
  dom.tutorialNext.addEventListener("click", () => {
    if (state.tutorialStep >= TUTORIAL_STEPS.length - 1) {
      closeTutorial();
      return;
    }
    state.tutorialStep += 1;
    paintTutorial();
  });
  dom.tutorial.addEventListener("click", (event) => {
    if (event.target === dom.tutorial) closeTutorial();
  });
  dom.navToggle.addEventListener("click", () => {
    if (dom.sidebar.dataset.open === "true") closeNavigation();
    else openNavigation();
  });
  dom.navScrim.addEventListener("click", closeNavigation);
  dom.navLinks.forEach((link) => link.addEventListener("click", closeNavigation));
  dom.dialogClose.addEventListener("click", closeDialog);
  dom.dialogCancel.addEventListener("click", closeDialog);
  dom.dialogForm.addEventListener("submit", submitResourceDialog);
  dom.dialog.addEventListener("click", (event) => {
    if (event.target === dom.dialog) closeDialog();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeNavigation();
  });
  window.addEventListener("hashchange", () => {
    const next = parseRoute(window.location.hash, routeNames);
    if (next === state.route) return;
    state.route = next;
    renderCurrentRoute();
    window.setTimeout(() => dom.content.focus({ preventScroll: true }), 0);
  });
  mobileNavigation.addEventListener("change", syncNavigationAccessibility);
}

function updateClock() {
  const now = new Date();
  dom.footerClock.textContent = new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(now);
  dom.footerClock.dateTime = now.toISOString();
}

async function initializeSession() {
  try {
    const payload = await client.me();
    showAuthenticated(payload);
  } catch (error) {
    if (error.status === 401 || error.status === 403) {
      showUnauthenticated();
    } else {
      showUnauthenticated(errorMessage(error));
    }
  }
}

bindEvents();
syncNavigationAccessibility();
updateClock();
window.setInterval(updateClock, 1000);
initializeSession();
