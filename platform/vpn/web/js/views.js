import { badge, button, element, loadingRows, pageHeader, panel, stateBox } from "./dom.js";
import { auditActorContext, auditActorLabel, auditOutcome, friendlyAuditAction } from "./resources.js";
import {
  countFrom,
  displayText,
  formatBytes,
  formatDateTime,
  formatNumber,
  humanize,
  includesSearch,
  pick,
  recordId,
  statusTone,
} from "./utils.js";

function cellContent(column, item) {
  const rawValue = column.value(item);
  const value = displayText(rawValue);

  switch (column.kind) {
    case "primary": {
      const secondary = column.secondary ? displayText(column.secondary(item), "") : "";
      return element(
        "div",
        {},
        element("strong", { text: value }),
        secondary ? element("span", { className: "secondary-cell", text: secondary }) : null,
      );
    }
    case "status":
      return badge(humanize(value), statusTone(value));
    case "badge":
      return badge(humanize(value), statusTone(value));
    case "datetime":
      return element("time", {
        text: formatDateTime(rawValue),
        dateTime: rawValue ? String(rawValue) : "",
      });
    case "boolean":
      return badge(rawValue ? "Enabled" : "Not enabled", rawValue ? "success" : "neutral");
    case "list":
      return element("span", { text: displayText(rawValue) });
    case "mono":
      return element("span", { className: "mono-cell", text: value });
    case "bytes":
      return element("span", { text: formatBytes(rawValue) });
    case "assessment": {
      const assessment = rawValue && typeof rawValue === "object" ? rawValue : {};
      return element(
        "div",
        { className: "assessment-cell" },
        badge(displayText(assessment.label, "Not assessed"), displayText(assessment.tone, "neutral")),
        assessment.detail ? element("span", { className: "secondary-cell", text: assessment.detail }) : null,
      );
    }
    default:
      return element("span", { text: humanize(value) || value });
  }
}

function renderTable(resource, config, collection, callbacks, filters) {
  const statusNeedle = filters.status.toLowerCase();
  const visibleItems = collection.items.filter((item) => {
    if (!includesSearch(item, filters.search)) return false;
    if (!statusNeedle) return true;
    const explicitStatus = pick(item, "status", "state", "approval_state", "result", "decision");
    const itemStatus = displayText(
      explicitStatus ?? (typeof item.enabled === "boolean" ? (item.enabled ? "enabled" : "disabled") : ""),
      "",
    ).toLowerCase();
    return itemStatus.replace(/\s+/g, "_") === statusNeedle;
  });

  if (!visibleItems.length) {
    const filtered = Boolean(filters.search || filters.status);
    return stateBox({
      symbol: filtered ? "0" : config.singular.slice(0, 2).toUpperCase(),
      title: filtered ? "No matching records" : `No ${config.title.toLowerCase()} yet`,
      message: filtered
        ? "Adjust the search or state filter and try again."
        : config.createLabel
          ? `Create the first controlled record with ${config.createLabel}.`
          : "Events will appear here when the platform records them.",
      action: filtered
        ? { label: "Clear filters", onClick: callbacks.onClearFilters }
        : config.createLabel
          ? { label: config.createLabel, className: "button button--primary", onClick: callbacks.onCreate }
          : null,
    });
  }

  const headerCells = config.columns.map((column) => element("th", { scope: "col", text: column.label }));
  headerCells.push(element("th", { scope: "col", text: "Actions" }));

  const rows = visibleItems.map((item) => {
    const cells = config.columns.map((column) => element("td", {}, cellContent(column, item)));
    const actionLabel = {
      applications: "Manage",
      devices: "Manage",
      identities: "Manage",
      policies: "Manage",
      gateways: "Manage",
      connections: "Inspect",
      "change-requests": "Review",
      audit: "Inspect",
      artifacts: "Inspect",
    }[resource] ?? "View";
    const actions = [
      button(actionLabel, {
        className: "button button--quiet button--small",
        on: { click: () => callbacks.onView(item) },
        attributes: { "aria-label": `${actionLabel} ${config.singular} ${recordId(item, resource) || displayText(config.columns[0].value(item))}` },
      }),
    ];
    if (resource === "artifacts") {
      actions.push(
        button("Download signed JSON", {
          className: "button button--secondary button--small",
          disabled: !recordId(item, resource),
          on: { click: () => callbacks.onDownload(item) },
          attributes: { "aria-label": `Download artifact ${displayText(config.columns[0].value(item))}` },
        }),
      );
    }
    cells.push(element("td", {}, element("div", { className: "cell-actions" }, actions)));
    return element("tr", {}, cells);
  });

  return element(
    "div",
    { className: "table-scroll" },
    element(
      "table",
      { className: "data-table" },
      element("caption", { text: `${config.title} registry` }),
      element("thead", {}, element("tr", {}, headerCells)),
      element("tbody", {}, rows),
    ),
  );
}

function renderPagination(collection, callbacks) {
  const totalPages = Math.max(1, Math.ceil(collection.total / collection.page_size));
  const start = collection.total ? ((collection.page - 1) * collection.page_size) + 1 : 0;
  const end = Math.min(collection.total, collection.page * collection.page_size);
  return element(
    "footer",
    { className: "pagination", attributes: { "aria-label": "Table pagination" } },
    element("span", { text: `${formatNumber(start)}-${formatNumber(end)} of ${formatNumber(collection.total)}` }),
    element(
      "div",
      { className: "pagination__actions" },
      button("Previous", {
        className: "button button--secondary button--small",
        disabled: collection.page <= 1,
        on: { click: () => callbacks.onPage(collection.page - 1) },
      }),
      button("Next", {
        className: "button button--secondary button--small",
        disabled: collection.page >= totalPages,
        on: { click: () => callbacks.onPage(collection.page + 1) },
      }),
    ),
  );
}

function renderToolbar(resource, config, collection, filters, callbacks, scopeOptions = [], scopeOptionsComplete = false, scopeOptionsError = null) {
  const searchInput = config.searchable === false ? null : element("input", {
    id: "resource-search",
    type: "search",
    name: "search",
    value: filters.search,
    placeholder: `Search ${config.title.toLowerCase()}`,
    maxLength: 100,
  });
  const searchForm = searchInput ? element(
    "form",
    {
      className: "search-field",
      role: "search",
      on: {
        submit: (event) => {
          event.preventDefault();
          callbacks.onSearch(searchInput.value.trim());
        },
      },
    },
    element("label", { htmlFor: "resource-search", text: `Search ${config.title.toLowerCase()}` }),
    searchInput,
  ) : null;

  const statusFilter = config.statuses.length
    ? element(
        "div",
        { className: "toolbar__select" },
        element("label", { htmlFor: "resource-state", text: "State" }),
        element(
          "select",
          {
            id: "resource-state",
            value: filters.status,
            on: { change: (event) => callbacks.onStatus(event.currentTarget.value) },
          },
          element("option", { value: "", text: "All states" }),
          config.statuses.map((status) => element("option", { value: status, text: humanize(status) })),
        ),
      )
    : null;
  const selectedScopeIsKnown = scopeOptions.some((option) => option.value === filters.application_id);
  const scopeInput = resource !== "artifacts"
    ? null
    : scopeOptionsComplete && scopeOptions.length
      ? element(
          "select",
          { id: "artifact-application-id" },
          element("option", { value: "", text: "Choose an approved application or reviewed disable record", selected: !filters.application_id }),
          !selectedScopeIsKnown && filters.application_id
            ? element("option", { value: filters.application_id, text: `Current record (${String(filters.application_id).slice(0, 8)})`, selected: true })
            : null,
          scopeOptions.map((option) => element("option", { value: option.value, text: option.label, selected: option.value === filters.application_id })),
        )
      : element("input", {
          id: "artifact-application-id",
          type: "text",
          value: filters.application_id ?? "",
          placeholder: scopeOptions.length ? "Choose a suggestion or enter an exact UUID" : "Application record UUID",
          maxLength: 36,
          pattern: "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}",
          title: "Choose a suggested application or enter a valid application UUID",
          attributes: scopeOptions.length ? { list: "artifact-application-options" } : undefined,
        });
  const scopeSuggestions = resource === "artifacts" && !scopeOptionsComplete && scopeOptions.length
    ? element("datalist", { id: "artifact-application-options" }, scopeOptions.map((option) => element("option", { value: option.value, label: option.label })))
    : null;
  const scopeForm = scopeInput
    ? element(
        "form",
        {
          className: "toolbar__scope",
          on: {
            submit: (event) => {
              event.preventDefault();
              callbacks.onScope(scopeInput.value.trim());
            },
          },
        },
        element("label", { htmlFor: "artifact-application-id", text: "Application" }),
        element("div", { className: "toolbar__scope-controls" }, scopeInput, button("View history", { className: "button button--secondary" })),
        scopeSuggestions,
        element("p", {
          className: "field__hint",
          text: scopeOptionsComplete && scopeOptions.length
            ? "Choose by friendly name; the short ID keeps the selection unambiguous."
            : scopeOptionsError ?? "The catalog has more than 100 applications. Choose a loaded suggestion or use the exact record ID as an advanced fallback.",
        }),
      )
    : null;

  return element(
    "div",
    { className: "toolbar" },
    element(
      "div",
      { className: "toolbar__filters" },
      scopeForm,
      searchForm,
      statusFilter,
    ),
    element("span", { className: "toolbar__meta", text: `${formatNumber(collection.total)} total records` }),
  );
}

export function renderResourcePage(container, options) {
  const {
    resource,
    config,
    collection,
    loading,
    error,
    filters,
    scopeOptions = [],
    scopeOptionsComplete = false,
    scopeOptionsError = null,
    callbacks,
    extraPanels = [],
  } = options;

  const actions = [
    button("Refresh", {
      className: "button button--secondary",
      disabled: loading,
      on: { click: callbacks.onRefresh },
    }),
  ];
  if (resource === "audit") {
    actions.push(button("Verify integrity", {
      className: "button button--secondary",
      disabled: loading,
      on: { click: (event) => callbacks.onVerify(event.currentTarget) },
    }));
    actions.push(button("Export verified activity", {
      className: "button button--secondary",
      disabled: loading,
      on: { click: (event) => callbacks.onExport(event.currentTarget) },
    }));
  }
  if (config.createLabel) {
    actions.push(button(config.createLabel, {
      className: "button button--primary",
      on: { click: callbacks.onCreate },
    }));
  }

  container.replaceChildren(
    pageHeader({
      eyebrow: config.eyebrow,
      title: config.title,
      description: config.description,
      actions,
    }),
  );

  const guidance = {
    applications: ["Register the application people need to open.", "Use its protected DNS name and VIP. Choose Manage to correct a review-stage record or retire one; records are retained instead of hard-deleted so approvals and activity remain traceable."],
    devices: ["Register and approve each computer.", "Use the collector when possible, review its fingerprint, then choose Manage computer to update inventory ownership, quarantine it, retire it, or permanently revoke a compromised certificate."],
    identities: ["Add people and teams used by access rules.", "A person without an administrator role can use approved applications but cannot change this portal."],
    policies: ["Choose who can use an application and from which computers.", "Start with a common template. Choose Manage to update or turn off a rule; rules are retained instead of hard-deleted so earlier access decisions stay explainable."],
    gateways: ["Check gateway health before admitting clients.", "Drain a gateway before maintenance; disable it only when it must not receive or keep sessions."],
    connections: ["See application-bound client sessions and their assigned gateways.", "Each row carries one application. It remains classical IKEv2 unless the gateway provides independently verified hybrid negotiation and downgrade-rejection evidence; a row alone is not proof of PQC."],
    "change-requests": ["Review important changes before they go live.", "The plain-language summary explains the intent; evidence, exact payload, timing, and rollback preserve auditability."],
    audit: ["See who did what and whether it succeeded.", "Verify integrity checks the tamper-evident chain. Export verified activity carries the current search and saves NDJSON only after the browser SHA-256 matches; preserve and escalate any failure."],
    artifacts: ["Prepare a signed configuration download for an approved application.", "Choose the application by name when available; review and approve the file before deployment."],
  }[resource];
  if (guidance) {
    container.append(element(
      "aside",
      { className: "discovery-tip", attributes: { "aria-label": "How to use this page" } },
      element("span", { className: "discovery-tip__icon", text: "?", attributes: { "aria-hidden": "true" } }),
      element("div", { className: "discovery-tip__body" },
        element("strong", { text: guidance[0] }),
        element("p", { text: guidance[1] }),
        callbacks.onHelp ? button("Show this in the tutorial", { className: "button button--quiet button--small", on: { click: callbacks.onHelp } }) : null,
      ),
    ));
  }

  if (loading) {
    container.append(
      element(
        "section",
        { className: "panel", attributes: { "aria-label": `Loading ${config.title.toLowerCase()}` } },
        loadingRows(),
      ),
    );
    return;
  }

  if (error) {
    container.append(
      element(
        "section",
        { className: "panel" },
        stateBox({
          symbol: "!",
          title: `Could not load ${config.title.toLowerCase()}`,
          message: error.message,
          action: { label: "Try again", onClick: callbacks.onRefresh },
        }),
      ),
    );
    return;
  }

  const tableCard = element(
    "section",
    { className: "table-card", attributes: { "aria-label": config.title } },
    renderTable(resource, config, collection, callbacks, filters),
    renderPagination(collection, callbacks),
  );
  const toolbar = renderToolbar(resource, config, collection, filters, callbacks, scopeOptions, scopeOptionsComplete, scopeOptionsError);
  if (resource === "artifacts" && !filters.application_id) {
    container.append(
      toolbar,
      element("section", { className: "table-card" }, stateBox({
        symbol: "APP",
        title: "Choose an application",
        message: scopeOptions.length
          ? "Choose the approved application by friendly name to review its signed configuration history, or prepare a new signed download."
          : "Load an approved application record to review its signed configuration history. The exact record ID remains available only as an advanced fallback.",
        action: { label: config.createLabel, className: "button button--primary", onClick: callbacks.onCreate },
      })),
    );
    return;
  }
  container.append(toolbar, ...extraPanels, tableCard);
}

export function renderIntegrationPage(container, options) {
  const { data = null, loading, error, onRefresh } = options;
  container.replaceChildren(pageHeader({
    eyebrow: "Integration health",
    title: "HexDNS and key readiness",
    description: "Monitor accepted DNS, HexShield, certificate, and key-lifecycle readiness without placing private keys or entropy in the control plane.",
    actions: [button("Refresh", { className: "button button--secondary", disabled: loading, on: { click: onRefresh } })],
  }));
  container.append(element(
    "aside",
    { className: "discovery-tip", attributes: { "aria-label": "Integration safety boundary" } },
    element("span", { className: "discovery-tip__icon", text: "i", attributes: { "aria-hidden": "true" } }),
    element("div", {},
      element("strong", { text: "Metadata and status only" }),
      element("p", { text: "After its signed source contract is commissioned, HexDNS may report key IDs, lifecycle state, validity, and generation. Raw seeds, entropy, private keys, API tokens, passwords, and OTPs are rejected." }),
    ),
  ));
  if (loading) {
    container.append(element("section", { className: "panel" }, loadingRows(4)));
    return;
  }
  if (error) {
    container.append(element("section", { className: "panel" }, stateBox({
      symbol: "!",
      title: "Could not load integration status",
      message: error.message,
      action: { label: "Try again", onClick: onRefresh },
    })));
    return;
  }

  const sources = data?.sources ?? [];
  const sourceCards = sources.map((source) => {
    const status = displayText(source.status, "unknown");
    return element(
      "article",
      { className: "integration-card" },
      element("div", { className: "integration-card__heading" },
        element("h3", { text: humanize(source.source) }),
        badge(humanize(status), statusTone(status)),
      ),
      element("dl", { className: "integration-facts" },
        element("dt", { text: "Accepted generation" }), element("dd", { text: displayText(source.highWaterGeneration, "0") }),
        element("dt", { text: "Last event" }), element("dd", { text: formatDateTime(source.lastEventAt) }),
        element("dt", { text: "Last snapshot" }), element("dd", { text: formatDateTime(source.lastSnapshotAt) }),
        element("dt", { text: "Unresolved deliveries" }), element("dd", { text: displayText(source.deadLetterCount, "0") }),
        element("dt", { text: "Last problem" }), element("dd", { text: humanize(displayText(source.lastErrorCode, "None")) }),
      ),
    );
  });
  const keyLifecycle = data?.capabilities?.keyLifecycle;
  const keyLifecycleEnabled = keyLifecycle?.intake === "enabled";
  const keyLifecycleSchemaReady = data?.capabilities?.provisionalEventTypes?.includes("key.lifecycle") === true
    && keyLifecycle?.contractVersion === 1;
  container.append(
    element("section", { className: "integration-grid", attributes: { "aria-label": "Integration sources" } }, sourceCards),
    element(
      "section",
      { className: "transition-box", attributes: { "aria-labelledby": "key-readiness-title" } },
      element("h3", { id: "key-readiness-title", text: "External key-provider readiness" }),
      badge(keyLifecycleEnabled ? "Enabled" : keyLifecycleSchemaReady ? "Schema ready; intake blocked" : "Not configured", keyLifecycleEnabled ? "success" : "warning"),
      element("p", {
        text: keyLifecycleEnabled
          ? "The commissioned source-bound key.lifecycle lane accepts verified HexDNS key IDs, activation, overlap, retirement, and revocation metadata."
          : keyLifecycleSchemaReady
            ? "The metadata shape is provisioned, but live intake and all provider-specific rotation commands fail closed until HexDNS supplies an approved source binding, signed-envelope format, pinned verification keys, retry rules, and recovery procedure."
            : "This server has not advertised a key-lifecycle metadata schema. Do not configure external key rotation.",
      }),
      element("p", { className: "field__hint", text: "Private key bytes always remain with the owning key service or HSM; they must never be sent through this integration API." }),
    ),
  );
}

function metricCard(label, value, note, icon) {
  return element(
    "article",
    { className: "metric-card" },
    element(
      "div",
      { className: "metric-card__top" },
      element("span", { className: "metric-card__label", text: label }),
      element("span", { className: "metric-card__icon", text: icon, attributes: { "aria-hidden": "true" } }),
    ),
    element("p", { className: "metric-card__value", text: formatNumber(value) }),
    element("p", { className: "metric-card__note", text: note }),
  );
}

function healthItems(data) {
  const source = data?.health ?? data?.services ?? data?.service_health;
  if (Array.isArray(source)) return source;
  if (source && typeof source === "object") {
    return Object.entries(source).map(([name, value]) => (
      value && typeof value === "object" ? { name, ...value } : { name, status: value }
    ));
  }
  return [];
}

function activityItems(data) {
  const source = data?.recent_activity ?? data?.recentActivity ?? data?.audit_events ?? data?.events;
  return Array.isArray(source) ? source.slice(0, 8) : [];
}

function renderHealth(data) {
  const items = healthItems(data);
  if (!items.length) {
    return stateBox({
      headingLevel: "h3",
      symbol: "H",
      title: "No health telemetry",
      message: "Service health will appear when the API reports component status.",
    });
  }
  return element(
    "ul",
    { className: "health-list" },
    items.map((item) => {
      const name = displayText(pick(item, "name", "service", "component"), "Service");
      const status = displayText(pick(item, "status", "state"), "unknown");
      return element(
        "li",
        {},
        element("span", { className: "health-list__name", text: humanize(name) }),
        badge(humanize(status), statusTone(status)),
      );
    }),
  );
}

function renderActivity(data) {
  const items = activityItems(data);
  if (!items.length) {
    return stateBox({
      headingLevel: "h3",
      symbol: "A",
      title: "No recent activity",
      message: "Audited changes and access decisions will appear here.",
    });
  }
  return element(
    "ol",
    { className: "activity-list" },
    items.map((item) => {
      const action = friendlyAuditAction(pick(item, "action", "event_type", "title"));
      const actor = auditActorLabel(item);
      const actorContext = auditActorContext(item);
      const outcome = auditOutcome(item);
      const target = displayText(pick(item, "target", "resource", "resource_id"), "platform");
      const timestamp = pick(item, "timestamp", "created_at", "occurred_at");
      return element(
        "li",
        {},
        element("span", { className: "activity-list__marker", attributes: { "aria-hidden": "true" } }),
        element(
          "div",
          { className: "activity-list__main" },
          element("div", { className: "activity-list__heading" },
            element("strong", { text: action }),
            badge(outcome.label, outcome.tone),
          ),
          element("span", { text: `${actor} / ${target}` }),
          element("span", { text: actorContext }),
          outcome.detail ? element("span", { className: "activity-list__problem", text: outcome.detail }) : null,
        ),
        element("time", { text: formatDateTime(timestamp), dateTime: timestamp ? String(timestamp) : "" }),
      );
    }),
  );
}

export function renderDashboard(container, options) {
  const { data = {}, loading, error, onRefresh, onTutorial } = options;
  container.replaceChildren(
    pageHeader({
      eyebrow: "Operational overview",
      title: "Operations console",
      description: "Local access inventory, gateway readiness, policy state, and audit evidence.",
      actions: [
        onTutorial ? button("Start guided setup", { className: "button button--quiet", on: { click: onTutorial } }) : null,
        button("Refresh", {
          className: "button button--secondary",
          disabled: loading,
          on: { click: onRefresh },
        }),
      ],
    }),
  );

  if (loading) {
    container.append(element("section", { className: "panel" }, loadingRows(6)));
    return;
  }

  if (error) {
    container.append(
      element("section", { className: "panel" }, stateBox({
        symbol: "!",
        title: "Could not load the operational overview",
        message: error.message,
        action: { label: "Try again", onClick: onRefresh },
      })),
    );
    return;
  }

  const counts = data.counts ?? data.metrics ?? data;
  const applications = countFrom(counts, "applications", "application_count", "total_applications");
  const devices = countFrom(counts, "devices", "device_count", "total_devices");
  const identities = countFrom(counts, "identities", "identity_count", "total_identities", "users");
  const changes = countFrom(counts, "pending_changes", "pending_change_requests", "changes_pending");

  container.append(
    element(
      "section",
      { className: "summary-grid", attributes: { "aria-label": "Platform totals" } },
      metricCard("Applications", applications, "Catalog and listener records", "APP"),
      metricCard("Computers", devices, "Registered client devices", "DEV"),
      metricCard("Identities", identities, "Users and service accounts", "ID"),
      metricCard("Pending changes", changes, "Approval queue", "CHG"),
    ),
    element(
      "div",
      { className: "dashboard-grid" },
      panel("Recent audited activity", renderActivity(data), {
        headerAction: element("a", { className: "button button--quiet button--small", href: "#/audit", text: "View audit log" }),
      }),
      element(
        "div",
        { className: "dashboard-stack" },
        panel("System status", renderHealth(data)),
        panel(
          "Control lanes",
          element(
            "ul",
            { className: "quick-link-list" },
            element("li", {}, element("a", { href: "#/applications", text: "Application registry" })),
            element("li", {}, element("a", { href: "#/devices", text: "Computer posture" })),
            element("li", {}, element("a", { href: "#/identities", text: "Identity mappings" })),
            element("li", {}, element("a", { href: "#/policies", text: "Access rules" })),
            element("li", {}, element("a", { href: "#/connections", text: "Secure connections" })),
            element("li", {}, element("a", { href: "#/change-requests", text: "Approvals" })),
          ),
        ),
      ),
    ),
  );
}
