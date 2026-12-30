import { ApiClient, ApiError } from "./api.js";
import { button, element } from "./dom.js";
import { createPqcPresentation } from "./pqc.js";

const client = new ApiClient({ onUnauthorized: () => {} });
const dom = {
  title: document.querySelector("#access-title"),
  description: document.querySelector("#access-description"),
  content: document.querySelector("#access-content"),
  error: document.querySelector("#access-error"),
  announcement: document.querySelector("#access-announcement"),
  activationTab: document.querySelector("#show-activation"),
  signinTab: document.querySelector("#show-signin"),
  main: document.querySelector("#access-main"),
};

const state = {
  step: "activate",
  busy: false,
  error: "",
  device: null,
  user: null,
  totp: null,
  downloadPath: "/access/download",
  downloadReceipt: null,
};

function announce(message) {
  dom.announcement.textContent = "";
  window.setTimeout(() => { dom.announcement.textContent = message; }, 20);
}

function errorMessage(error) {
  if (error instanceof ApiError) {
    if (["DEVICE_CERTIFICATE_REQUIRED", "DEVICE_CERTIFICATE_REJECTED", "UNLISTED_DEVICE"].includes(error.code)) {
      return "This computer has not finished secure device setup. Ask your administrator for the Windows app made for this computer, install it, then open Secure Transmission and select Sign in.";
    }
    return error.message;
  }
  return "The local access service could not complete the request.";
}

function formField(id, label, options = {}) {
  const control = element("input", {
    id,
    name: options.name ?? id,
    type: options.type ?? "text",
    required: true,
    minLength: options.minLength,
    maxLength: options.maxLength,
    pattern: options.pattern,
    inputMode: options.inputMode,
    autocomplete: options.autocomplete ?? "off",
    autocapitalize: options.autocapitalize,
    spellcheck: options.spellcheck,
  });
  return element(
    "div",
    { className: "field" },
    element("label", { htmlFor: id, text: label }),
    control,
    options.hint ? element("p", { className: "field__hint", text: options.hint }) : null,
  );
}

function setBusy(value) {
  state.busy = value;
  render();
}

function transition(step, message) {
  state.step = step;
  state.error = "";
  if (step !== "download") state.downloadReceipt = null;
  render();
  if (message) announce(message);
  window.setTimeout(() => dom.content.querySelector("input, button")?.focus(), 0);
}

async function publicPost(path, payload) {
  return client.request(path, { method: "POST", body: payload, csrf: false });
}

function normalizedDownloadPath(payload) {
  const candidate = payload?.download_path ?? payload?.download_url ?? "/access/download";
  if (typeof candidate !== "string") return "/access/download";
  if (candidate.startsWith("/api/v1/access/")) return candidate.slice("/api/v1".length);
  return /^\/access\/[a-z0-9/_-]*$/i.test(candidate) ? candidate : "/access/download";
}

async function submitActivation(event) {
  event.preventDefault();
  const code = String(new FormData(event.currentTarget).get("activation_code") ?? "").trim();
  if (!code) return;
  setBusy(true);
  try {
    const result = await publicPost("/access/activate", { activation_code: code });
    state.device = result?.device ?? null;
    transition(
      "signup",
      "Device activation accepted. Create an account, or select Sign in if your administrator already created one.",
    );
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    setBusy(false);
  }
}

async function submitSignup(event) {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  const password = String(data.get("password") ?? "");
  const confirmation = String(data.get("password_confirmation") ?? "");
  if (password.length < 15) {
    state.error = "Use a password of at least 15 characters.";
    render();
    return;
  }
  if (password !== confirmation) {
    state.error = "The password confirmation does not match.";
    render();
    return;
  }
  setBusy(true);
  try {
    const result = await publicPost("/access/signup", {
      username: String(data.get("username") ?? "").trim().toLowerCase(),
      display_name: String(data.get("display_name") ?? "").trim(),
      password,
    });
    state.user = result?.identity ?? result?.user ?? null;
    state.totp = result?.mfa_enrollment ?? result?.totp ?? result?.mfa ?? {
      secret: result?.totp_secret,
      otpauth_uri: result?.otpauth_uri,
      qr_data_url: result?.qr_data_url,
    };
    transition("totp", "Account created. Confirm mandatory authenticator enrollment.");
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    setBusy(false);
  }
}

async function submitTotp(event) {
  event.preventDefault();
  const code = String(new FormData(event.currentTarget).get("mfa_code") ?? "").trim();
  if (!/^\d{6}$/.test(code)) {
    state.error = "Enter the current 6-digit authenticator code.";
    render();
    return;
  }
  setBusy(true);
  try {
    const result = await publicPost("/access/totp/confirm", { mfa_code: code });
    state.user = result?.identity ?? result?.user ?? state.user;
    state.downloadPath = normalizedDownloadPath(result);
    transition("download", "Authenticator enrollment confirmed. The client is ready to download.");
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    setBusy(false);
  }
}

async function submitSignin(event) {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  setBusy(true);
  try {
    const result = await publicPost("/access/signin", {
      username: String(data.get("username") ?? "").trim().toLowerCase(),
      password: String(data.get("password") ?? ""),
      mfa_code: String(data.get("mfa_code") ?? "").trim(),
      force_credentials: true,
    });
    state.user = result?.identity ?? result?.user ?? null;
    state.downloadPath = normalizedDownloadPath(result);
    const continuation = oidcContinuation();
    if (continuation) {
      window.location.assign(continuation);
      return;
    }
    transition("download", "Sign-in complete. Assigned applications can now be loaded by the client.");
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    setBusy(false);
  }
}

async function downloadClient() {
  state.downloadReceipt = null;
  setBusy(true);
  try {
    const result = await client.download(state.downloadPath);
    if (result.scope !== "device") {
      throw new ApiError("The download was not bound to this approved computer.", {
        code: "download_scope_rejected",
      });
    }
    const url = URL.createObjectURL(result.blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = result.fileName;
    anchor.rel = "noopener";
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    state.downloadReceipt = {
      fileName: result.fileName,
      sha256: result.sha256,
      sizeBytes: result.sizeBytes,
      context: "This approved computer only",
    };
    announce(`Secure Transmission client download started. Verified size ${formatBytes(result.sizeBytes)}.`);
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    setBusy(false);
  }
}

function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isSafeInteger(bytes) || bytes < 0) return "Unknown size";
  if (bytes < 1_024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let amount = bytes / 1_024;
  let unit = units[0];
  for (let index = 1; index < units.length && amount >= 1_024; index += 1) {
    amount /= 1_024;
    unit = units[index];
  }
  return `${amount.toFixed(amount >= 10 ? 1 : 2)} ${unit}`;
}

function renderActivation() {
  return element(
    "form",
    { className: "access-form", on: { submit: submitActivation } },
    element("p", { className: "step-help", text: "Find the code in the message or printout from your administrator. It works once and expires after 24 hours." }),
    formField("activation-code", "Activation code", { name: "activation_code", maxLength: 128, autocomplete: "one-time-code", hint: "Type or paste the code exactly as shown." }),
    button(state.busy ? "Checking..." : "Continue", { type: "submit", className: "button button--primary button--wide", disabled: state.busy }),
  );
}

function renderSignup() {
  return element(
    "form",
    { className: "access-form", on: { submit: submitSignup } },
    state.device ? element("p", { className: "inline-alert inline-alert--info", text: `Activated device: ${String(state.device.hostname ?? state.device.label ?? "approved LAN device").slice(0, 200)}` }) : null,
    formField("signup-username", "Username", { name: "username", maxLength: 128, autocomplete: "username", autocapitalize: "none", spellcheck: false }),
    formField("signup-display-name", "Display name", { name: "display_name", maxLength: 200, autocomplete: "name" }),
    formField("signup-password", "Passphrase", { name: "password", type: "password", minLength: 15, maxLength: 256, autocomplete: "new-password", hint: "Use 15 or more characters. A short sentence with spaces is easier to remember." }),
    formField("signup-password-confirmation", "Confirm password", { name: "password_confirmation", type: "password", minLength: 15, maxLength: 256, autocomplete: "new-password" }),
    button(state.busy ? "Creating account..." : "Create user account", { type: "submit", className: "button button--primary button--wide", disabled: state.busy }),
    button("I already have an account", {
      type: "button",
      className: "button button--quiet button--wide",
      disabled: state.busy,
      on: { click: () => transition("signin", "Use the account your administrator created for you.") },
    }),
  );
}

function renderTotp() {
  const qrSource = state.totp?.qr_code_data_uri ?? state.totp?.qr_data_url;
  const qr = typeof qrSource === "string" && /^data:image\/(?:svg\+xml|png|jpeg|gif);base64,/i.test(qrSource)
    ? element("img", { className: "access-totp-qr", src: qrSource, alt: "Authenticator enrollment QR code" })
    : null;
  const secret = state.totp?.secret;
  const otpauthUri = typeof state.totp?.otpauth_uri === "string" && state.totp.otpauth_uri.startsWith("otpauth://")
    ? state.totp.otpauth_uri
    : "";
  return element(
    "form",
    { className: "access-form", on: { submit: submitTotp } },
    element("ol", { className: "mini-steps" }, element("li", { text: "Open an authenticator app on your phone." }), element("li", { text: "Tap Add account, then scan the QR code below." }), element("li", { text: "Enter the 6-digit number shown in the app." })),
    qr,
    secret ? element("div", { className: "field" }, element("label", { htmlFor: "totp-secret", text: "Manual setup key" }), element("input", { id: "totp-secret", type: "text", readOnly: true, value: String(secret), autocomplete: "off", spellcheck: false })) : null,
    otpauthUri ? element("div", { className: "field" }, element("label", { htmlFor: "totp-uri", text: "Manual setup URI" }), element("textarea", { id: "totp-uri", readOnly: true, rows: 3, value: otpauthUri, autocomplete: "off", spellcheck: false }), element("p", { className: "field__hint", text: "Treat this one-time URI like an MFA secret." })) : null,
    formField("totp-code", "6-digit code", { name: "mfa_code", maxLength: 6, pattern: "[0-9]{6}", inputMode: "numeric", autocomplete: "one-time-code" }),
    button(state.busy ? "Confirming..." : "Confirm authenticator", { type: "submit", className: "button button--primary button--wide", disabled: state.busy }),
  );
}

function renderSignin() {
  return element(
    "form",
    { className: "access-form", on: { submit: submitSignin } },
    element("p", { className: "step-help", text: "Use your username, passphrase, and the current 6-digit code from your authenticator app." }),
    formField("signin-username", "Username", { name: "username", maxLength: 128, autocomplete: "username", autocapitalize: "none", spellcheck: false }),
    formField("signin-password", "Password", { name: "password", type: "password", maxLength: 256, autocomplete: "current-password" }),
    formField("signin-totp", "6-digit code", { name: "mfa_code", maxLength: 6, pattern: "[0-9]{6}", inputMode: "numeric", autocomplete: "one-time-code" }),
    button(state.busy ? "Signing in..." : "Sign in securely", { type: "submit", className: "button button--primary button--wide", disabled: state.busy }),
  );
}

function renderDownload() {
  const name = state.user?.display_name ?? state.user?.name ?? state.user?.username;
  const receipt = state.downloadReceipt;
  return element(
    "div",
    { className: "access-download" },
    element("span", { className: "access-download__icon", attributes: { "aria-hidden": "true" } }),
    element("h3", { text: name ? `Ready for ${String(name).slice(0, 200)}` : "Client access is ready" }),
    element("p", { text: "Download the app made for this computer. Open the downloaded file and follow the installation prompts." }),
    element("p", { className: "field__hint", text: "After installation, open Secure Transmission to see only the applications assigned to you." }),
    receipt ? element(
      "section",
      { className: "access-download__receipt", attributes: { "aria-label": "Downloaded package integrity details" } },
      element("h4", { text: "Downloaded package details" }),
      element("dl", {},
        element("dt", { text: "File" }),
        element("dd", { text: receipt.fileName }),
        element("dt", { text: "Size" }),
        element("dd", { text: `${formatBytes(receipt.sizeBytes)} (${receipt.sizeBytes} bytes)` }),
        element("dt", { text: "Package context" }),
        element("dd", { text: receipt.context }),
        element("dt", { text: "Server-verified SHA-256" }),
        element("dd", {}, element("code", { text: receipt.sha256 })),
      ),
    ) : null,
    button(state.busy ? "Preparing download..." : "Download the Windows app", { className: "button button--primary button--wide", disabled: state.busy, on: { click: downloadClient } }),
    button("Sign in as another user", { className: "button button--quiet button--wide", disabled: state.busy, on: { click: () => transition("signin") } }),
  );
}

function render() {
  const contentByStep = {
    activate: ["Set up this computer", "Step 1 of 4: enter the code from your administrator.", renderActivation],
    signup: ["Create your account", "Step 2 of 4: enter your name and choose a passphrase.", renderSignup],
    totp: ["Connect your phone", "Step 3 of 4: scan the QR code with an authenticator app.", renderTotp],
    signin: ["Welcome back", "Sign in to see the applications assigned to you.", renderSignin],
    download: ["You're ready", "Step 4 of 4: install the Secure Transmission app.", renderDownload],
  };
  const [title, description, renderer] = contentByStep[state.step];
  dom.title.textContent = title;
  dom.description.textContent = description;
  dom.error.textContent = state.error;
  dom.error.hidden = !state.error;
  dom.activationTab.setAttribute("aria-current", ["activate", "signup", "totp"].includes(state.step) ? "page" : "false");
  dom.signinTab.setAttribute("aria-current", state.step === "signin" ? "page" : "false");
  dom.content.replaceChildren(renderer());
}

async function handlePortalLaunch() {
  const params = new URLSearchParams(window.location.search);
  const fragment = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  // Portal tokens are accepted only from the URL fragment so they never
  // enter HTTP request targets, proxy logs, referrers, or server histories.
  const launchToken = fragment.get("portal_launch_token");
  params.delete("portal_launch_token");
  const forceSignin = params.get("mode") === "signin"
    || params.get("force_credentials") === "true"
    || params.get("force_login") === "1"
    || params.get("prompt") === "login";
  if (launchToken) {
    params.set("mode", "signin");
    const query = params.toString();
    window.history.replaceState({}, "", `${window.location.pathname}${query ? `?${query}` : ""}`);
    try {
      await publicPost("/access/portal-launch", { portal_launch_token: launchToken });
    } catch (error) {
      state.error = errorMessage(error);
    }
    state.step = "signin";
  } else if (forceSignin) {
    state.step = "signin";
  }
}

function oidcContinuation() {
  const encoded = new URLSearchParams(window.location.search).get("continue");
  if (!encoded || !/^[A-Za-z0-9_-]{16,4096}$/.test(encoded)) return null;
  try {
    const normalized = encoded.replaceAll("-", "+").replaceAll("_", "/");
    const padding = "=".repeat((4 - (normalized.length % 4)) % 4);
    const target = window.atob(`${normalized}${padding}`);
    const resolved = new URL(target, window.location.origin);
    if (
      resolved.origin !== window.location.origin
      || resolved.pathname !== "/api/v1/oidc/authorize"
      || resolved.username
      || resolved.password
      || resolved.hash
      || target.includes("\\")
    ) return null;
    return `${resolved.pathname}${resolved.search}`;
  } catch {
    return null;
  }
}

dom.activationTab.addEventListener("click", () => transition("activate"));
dom.signinTab.addEventListener("click", () => transition("signin"));

const pqc = createPqcPresentation();
pqc.mount("#access-pqc-badge");
pqc.startAutoRefresh();
await handlePortalLaunch();
render();
dom.main.focus({ preventScroll: true });
