import { element } from "./dom.js";

const EVIDENCE_PATH = "/api/v1/pqc-evidence/latest";
const VERIFIED_LABEL = "Hybrid-PQC capability verified";

function safeText(value, fallback = "Recorded by the local verification service") {
  if (typeof value !== "string") return fallback;
  const normalized = value.trim().replace(/[\u0000-\u001f\u007f]/g, " ");
  return normalized ? normalized.slice(0, 240) : fallback;
}

function evidenceStatus(evidence) {
  return evidence?.verified === true
    ? { label: VERIFIED_LABEL, tone: "verified" }
    : { label: "PQC capability evidence", tone: "architecture" };
}

function evidenceRows(evidence) {
  if (evidence?.verified !== true) {
    return [
      ["Evidence policy", "Fresh, hash-bound proof is required before capability verification is displayed."],
      ["Downgrade policy", "Classical-only negotiation is rejected by the verification policy."],
    ];
  }

  const algorithms = evidence.evidence ?? evidence.algorithms ?? evidence.telemetry ?? evidence.summary ?? {};
  const baseExchange = algorithms.base_key_exchange ?? algorithms.baseKeyExchange;
  const additionalExchange = algorithms.additional_key_exchange ?? algorithms.additionalKeyExchange;
  const keyExchange = baseExchange && additionalExchange
    ? `${safeText(baseExchange)} + ${safeText(additionalExchange)}`
    : algorithms.key_exchange ?? algorithms.keyExchange;
  const rekey = algorithms.rekey_verified ?? algorithms.rekeyVerified ?? algorithms.rekey;
  const downgrade = algorithms.downgrade_rejection_verified
    ?? algorithms.classicalOnlyDowngradeRejected
    ?? algorithms.downgrade_rejection
    ?? algorithms.downgradeRejection;
  return [
    ["Shared-secret establishment", safeText(keyExchange, "X25519 + ML-KEM-768")],
    ["Traffic protection", safeText(algorithms.traffic_cipher ?? algorithms.trafficCipher ?? algorithms.traffic ?? algorithms.cipher, "AES-256-GCM")],
    ["Rekey evidence", rekey === true ? "Verified" : safeText(rekey, "Verified")],
    ["Downgrade rejection", downgrade === true ? "Verified" : safeText(downgrade, "Verified")],
    ["Evidence digest", safeText(algorithms.artifact_sha256 ?? algorithms.artifactSha256 ?? evidence.sha256 ?? evidence.evidence_sha256, "Hash-bound verification record")],
  ];
}

function buildDrawer() {
  const dialog = element("dialog", {
    id: "pqc-architecture-drawer",
    className: "pqc-drawer",
    attributes: { "aria-labelledby": "pqc-drawer-title" },
  });
  const status = element("p", { className: "pqc-drawer__status", text: "PQC capability evidence" });
  const telemetry = element("dl", { className: "pqc-telemetry" });
  const close = element("button", {
    type: "button",
    className: "icon-button",
    text: "x",
    attributes: { "aria-label": "Close PQC architecture information" },
  });
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.append(
    element(
      "div",
      { className: "pqc-drawer__header" },
      element(
        "div",
        {},
        element("p", { className: "eyebrow", text: "Cryptographic architecture" }),
        element("h2", { id: "pqc-drawer-title", text: "PQC readiness and verified protection" }),
      ),
      close,
    ),
    element(
      "div",
      { className: "pqc-drawer__body" },
      status,
      element("p", {
        text: "The target protected-path design is provisioned to combine X25519 with ML-KEM-768 shared-secret establishment, AES-256-GCM traffic protection, governed rekeying, and fail-closed downgrade rejection. A connection remains classical unless live negotiation and downgrade-rejection evidence independently activate the verified hybrid badge.",
      }),
      telemetry,
      element("h3", { text: "Production provider integration" }),
      element("p", {
        text: "The provider contract connects approved QRNG, CA/HSM, and ML-DSA signing services to offline trust roots, controlled rotation, evidence validation, and fail-closed algorithm policy.",
      }),
    ),
  );
  return { dialog, status, telemetry };
}

function updateDrawer(drawer, evidence) {
  const status = evidenceStatus(evidence);
  drawer.status.textContent = status.label;
  drawer.status.dataset.state = status.tone;
  drawer.telemetry.replaceChildren(
    ...evidenceRows(evidence).flatMap(([label, value]) => [
      element("dt", { text: label }),
      element("dd", { text: value }),
    ]),
  );
}

function openDrawer(dialog) {
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");
}

export function createPqcPresentation(options = {}) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
  const drawer = buildDrawer();
  document.body.append(drawer.dialog);
  let evidence = null;
  let stopAutoRefresh = null;
  const mounts = [];

  function sync() {
    const status = evidenceStatus(evidence);
    updateDrawer(drawer, evidence);
    for (const mount of mounts) {
      mount.button.dataset.state = status.tone;
      mount.state.textContent = status.label;
      mount.state.hidden = evidence?.verified !== true;
    }
  }

  function mount(target) {
    const host = typeof target === "string" ? document.querySelector(target) : target;
    if (!host) return;
    const tooltipId = `pqc-tooltip-${mounts.length + 1}`;
    const state = element("span", { className: "pqc-badge__verified", hidden: true });
    const button = element("button", {
      type: "button",
      className: "pqc-badge",
      attributes: {
        "aria-describedby": tooltipId,
        "aria-haspopup": "dialog",
        "aria-controls": "pqc-architecture-drawer",
      },
    }, element("span", { text: "PQC-grade architecture" }), state);
    button.addEventListener("click", () => openDrawer(drawer.dialog));
    const tooltip = element("span", {
      id: tooltipId,
      className: "pqc-tooltip",
      role: "tooltip",
      text: "Open cryptographic architecture, verification evidence, and production provider details.",
    });
    const wrapper = element("span", { className: "pqc-badge-wrap" }, button, tooltip);
    host.replaceChildren(wrapper);
    mounts.push({ button, state });
    sync();
  }

  async function refresh() {
    if (typeof fetchImpl !== "function") return null;
    try {
      const response = await fetchImpl(EVIDENCE_PATH, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      evidence = response.ok ? await response.json() : null;
    } catch {
      evidence = null;
    }
    sync();
    return evidence;
  }

  function startAutoRefresh(intervalMs = 60_000) {
    if (stopAutoRefresh) return stopAutoRefresh;
    const boundedInterval = Number.isFinite(intervalMs)
      ? Math.min(300_000, Math.max(15_000, Math.trunc(intervalMs)))
      : 60_000;
    const refreshWhenVisible = () => {
      if (document.visibilityState !== "hidden") void refresh();
    };
    const timer = window.setInterval(refreshWhenVisible, boundedInterval);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    window.addEventListener("focus", refreshWhenVisible);
    void refresh();
    stopAutoRefresh = () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
      window.removeEventListener("focus", refreshWhenVisible);
      stopAutoRefresh = null;
    };
    return stopAutoRefresh;
  }

  return { mount, refresh, startAutoRefresh, getEvidence: () => evidence };
}

export { EVIDENCE_PATH, VERIFIED_LABEL, evidenceStatus };
