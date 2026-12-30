import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(testsDir, "..");

test("document ships a strict CSP and external module assets", async () => {
  const html = await readFile(path.join(webDir, "index.html"), "utf8");
  assert.match(html, /Content-Security-Policy/i);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /object-src 'none'/);
  assert.match(html, /script-src 'self'/);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/i);
  assert.match(html, /<script type="module" src="\.\/js\/app\.js"><\/script>/);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, "inline event handlers violate CSP");
});

test("login and shell include core accessibility semantics", async () => {
  const html = await readFile(path.join(webDir, "index.html"), "utf8");
  assert.match(html, /class="skip-link" href="#login-content"/);
  assert.match(html, /role="status" aria-live="polite"/);
  assert.match(html, /role="alert"/);
  assert.match(html, /<nav[^>]+aria-label="Administration"/);
  assert.match(html, /id="main-content"[^>]+tabindex="-1"/);
  assert.match(html, /autocomplete="username"/);
  assert.match(html, /autocomplete="current-password"/);
  assert.match(html, /autocomplete="one-time-code"/);
  assert.match(html, /inputmode="numeric"/);
  assert.match(html, /minlength="6"\s+maxlength="6"/);
});

test("all requested administration routes are represented in navigation", async () => {
  const html = await readFile(path.join(webDir, "index.html"), "utf8");
  for (const route of [
    "dashboard",
    "applications",
    "devices",
    "identities",
    "policies",
    "gateways",
    "connections",
    "integrations",
    "change-requests",
    "audit",
    "artifacts",
  ]) {
    assert.match(html, new RegExp(`data-route="${route}"`));
  }
  assert.doesNotMatch(html, /data-route="demo-onboarding"|Guided setup/u);
});

test("administrator tutorial, tunnel inventory, and HexDNS key-readiness view are explicit", async () => {
  const [html, app, resources, views, pqc] = await Promise.all([
    readFile(path.join(webDir, "index.html"), "utf8"),
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "resources.js"), "utf8"),
    readFile(path.join(webDir, "js", "views.js"), "utf8"),
    readFile(path.join(webDir, "js", "pqc.js"), "utf8"),
  ]);
  assert.match(html, /Help and tutorial/u);
  assert.match(html, /id="tutorial-dialog"/u);
  assert.match(app, /TUTORIAL_STEPS/u);
  assert.match(resources, /Classical IKEv2 \(PQC not active\)/u);
  assert.match(pqc, /connection remains classical unless live negotiation/u);
  assert.match(app, /assertions and session records are bound to one application/u);
  assert.match(app, /row by itself is not proof of PQC or of a dedicated CHILD_SA/u);
  assert.match(app, /attachConnectionApplicationNames/u);
  assert.match(app, /integrations\/sources\/hexdns\/status/u);
  assert.match(views, /Schema ready; intake blocked/u);
  assert.match(views, /live intake and all provider-specific rotation commands fail closed/u);
  assert.match(views, /Private key bytes always remain/u);
});

test("activity export is offered only after browser digest verification", async () => {
  const [api, app, views] = await Promise.all([
    readFile(path.join(webDir, "js", "api.js"), "utf8"),
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "views.js"), "utf8"),
  ]);
  const methodStart = api.indexOf("async downloadAuditExport");
  const methodEnd = api.indexOf("\n  async request", methodStart);
  assert.ok(methodStart >= 0 && methodEnd > methodStart, "verified audit download method is missing");
  const method = api.slice(methodStart, methodEnd);
  assert.match(views, /Export verified activity/u);
  assert.match(api, /auditExportPath/u);
  assert.match(method, /x-content-sha256/u);
  assert.match(method, /subtle\.digest\("SHA-256", bytes\)/u);
  assert.match(method, /actualSha256 !== expectedSha256/u);
  assert.match(method, /audit_export_digest_mismatch/u);
  assert.doesNotMatch(method, /content-disposition/u, "the browser must generate the audit filename locally");
  const verified = app.indexOf("await client.downloadAuditExport(path)");
  const offered = app.indexOf("URL.createObjectURL(result.blob)", verified);
  assert.ok(verified >= 0 && offered > verified, "the download link must be created only after verification returns");
  assert.match(app, /localAuditExportFilename\(\)/u);
  assert.match(app, /Activity export was not downloaded/u);
});

test("protected application transitions carry an approved change request reference", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /payload\.change_request_id\s*=/);
  assert.match(source, /requiresApprovedChange/);
});

test("approvals and configuration downloads use friendly selectors without weakening evidence", async () => {
  const [app, resources, views] = await Promise.all([
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "resources.js"), "utf8"),
    readFile(path.join(webDir, "js", "views.js"), "utf8"),
  ]);
  assert.match(app, /wireReviewedChangeDraft/u);
  assert.match(app, /The requester may submit this draft but cannot approve their own request/u);
  assert.match(app, /different named administrator must independently compare/u);
  assert.match(app, /changeApprovalReviewPanel/u);
  assert.match(resources, /buildReviewedChangeDraft/u);
  assert.match(app, /independent authoritative approval or evidence system/u);
  assert.match(resources, /evidence_sha256:[\s\S]*\.toLowerCase\(\)/u);
  assert.match(resources, /proposed_change:\s*JSON\.parse/u);
  assert.match(views, /Choose an approved application/u);
  assert.match(views, /exact record ID as an advanced fallback/u);
});

test("application details distinguish catalog state from network enforcement", async () => {
  const [source, resources] = await Promise.all([
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "resources.js"), "utf8"),
  ]);
  assert.match(source, /applicationProtectionStatusPanel\(item\)/u);
  assert.match(source, /resource === "applications" \? applicationProtectionStatusPanel/u);
  assert.match(source, /Create access rule/u);
  assert.match(source, /applicationPolicyDraftValues\(item\)/u);
  assert.match(source, /Edit application/u);
  assert.match(source, /openEditApplicationDialog\(item\)/u);
  assert.match(source, /field\.name === "id"/u);
  assert.match(source, /Immutable shared integration ID/u);
  assert.match(resources, /Publication alone does not block direct backend or LAN access/u);
  assert.match(resources, /active VPN gateway, an applied access rule/u);
  assert.match(resources, /function applicationPayload\(formData, status = "draft", metadata = \{\}\)/u);
  assert.match(resources, /Shared integration ID \(optional\)/u);
  assert.match(resources, /const \{ id: _immutableId, \.\.\.payload \} = applicationPayload\(/u);
  assert.match(resources, /return payload;/u);
});

test("policy edits optionally carry a validated approved change request reference", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /actionPayload\.change_request_id\s*=/);
  assert.match(source, /changeRequest:\s*true/);
  assert.match(source, /published or suspended application/);
  assert.match(source, /UUID_PATTERN\.test\(approvedChangeId\)/);
});

test("administrator can fully edit existing access rule fields", async () => {
  const [source, resources] = await Promise.all([
    readFile(path.join(webDir, "js", "app.js"), "utf8"),
    readFile(path.join(webDir, "js", "resources.js"), "utf8"),
  ]);
  assert.match(source, /Edit access rule/u);
  assert.match(source, /openEditPolicyDialog/u);
  assert.match(source, /state\.dialogMode = "edit"/u);
  assert.match(source, /expected_version: version/u);
  assert.match(source, /client\.update\(itemPath\(resource, id\)/u);
  assert.match(resources, /Start with a common rule/u);
  assert.match(resources, /ACCESS_RULE_TEMPLATES/u);
});

test("administrator can centrally control every registered device state", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /Administrator device control/);
  assert.match(source, /Activate registered computer/);
  assert.match(source, /Quarantine temporarily \(certificate unchanged\)/);
  assert.match(source, /Block as lost \(certificate unchanged\)/);
  assert.match(source, /Permanently revoke certificate and block/);
  assert.match(source, /Retire record only \(certificate unchanged\)/);
  assert.match(source, /itemPath\(resource, id, "revoke"\)/);
  assert.match(source, /cannot be approved or made valid again/);
  assert.doesNotMatch(source, /certificate_revoked_at:\s*null/);
  assert.match(source, /Automatic safety check/);
  assert.match(source, /deviceSafetyAssessment/);
});

test("administrator can activate, drain, and disable an exact VPN gateway", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /Activate gateway/);
  assert.match(source, /Drain gateway/);
  assert.match(source, /Disable and revoke sessions/);
  assert.match(source, /expected_control_version:\s*controlVersion/);
  assert.match(source, /fresh exact firewall generation/);
});

test("administrator can end an active secure connection with an audited revocation", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /End connection/);
  assert.match(source, /itemPath\(resource, id, "terminate"\)/);
  assert.match(source, /reason:\s*"administrator_requested"/);
  assert.match(source, /durable tunnel-session revocation/);
  assert.match(source, /must reconnect to create a new tunnel/);
  assert.match(source, /signed-in session was not revoked/);
  assert.doesNotMatch(source, /must sign in and connect again/);
});

test("administrator can run an audited application access check from the portal", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /Test an access decision \(advanced\)/);
  assert.match(source, /same audited decision service as the gateway/);
  assert.match(source, /client\.create\(\"\/policy\/decide\"/);
  assert.match(source, /client\.create\(\"\/demo\/device-access\"/);
  assert.match(source, /Person record ID/);
  assert.match(source, /Computer certificate serial/);
  assert.match(source, /MFA satisfied/);
  assert.match(source, /Grant this device/);
  assert.match(source, /Revoke this device/);
  assert.match(source, /Allow any user on device/);
  assert.match(source, /Restrict to identity/);
  assert.match(source, /set-user-scope/);
  assert.match(source, /selected_identity/);
  assert.match(source, /List demo devices/);
  assert.match(source, /useDemoDeviceForAccessCheck/);
  assert.match(source, /Registered demo devices/);
  assert.match(source, /certificate_serial/);
  assert.match(source, /Use device/);
  assert.match(source, /result\.gateway_policy_epoch/);
  assert.match(source, /demoResult\.gateway_policy_epoch/);
  assert.match(source, /User scope/);
  assert.match(source, /Backends: none disclosed/);
  assert.match(source, /Check application access[\s\S]*type:\s*"submit"/);
  assert.match(source, /Grant this device[\s\S]*type:\s*"button"/);
  assert.match(source, /Revoke this device[\s\S]*type:\s*"button"/);
  assert.match(source, /Use device[\s\S]*type:\s*"button"/);
});

test("administrator receives one-time MFA enrollment material after local user creation", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /One-time MFA enrollment/);
  assert.match(source, /Scan with Google Authenticator/);
  assert.match(source, /qr_code_data_uri/);
  assert.match(source, /otpauth_uri/);
  assert.match(source, /Manual setup URI/);
  assert.match(source, /readOnly:\s*true/);
  assert.match(source, /shown only in this response and cannot be retrieved later/);
  assert.match(source, /do not store it in tickets or chat/);
});

test("administrator can reset local test user passwords from the portal", async () => {
  const source = await readFile(path.join(webDir, "js", "app.js"), "utf8");
  assert.match(source, /Local test password/);
  assert.match(source, /Reset local password/);
  assert.match(source, /Confirm new password/);
  assert.match(source, /new password must contain at least 15 characters/);
  assert.match(source, /password confirmation does not match/);
  assert.match(source, /revoke all of their active sessions/);
  assert.match(source, /password:\s*password\.value/);
  assert.match(source, /Local password reset and active sessions revoked/);
  assert.match(source, /Production password lifecycle belongs to the authoritative IdP/);
});

test("static controls have unique identifiers, labels, and explicit button types", async () => {
  const html = await readFile(path.join(webDir, "index.html"), "utf8");
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(new Set(ids).size, ids.length, "duplicate static id detected");
  for (const match of html.matchAll(/<label[^>]+for="([^"]+)"/g)) {
    assert.ok(ids.includes(match[1]), `label target ${match[1]} does not exist`);
  }
  for (const match of html.matchAll(/<button\b([^>]*)>/g)) {
    assert.match(match[1], /\btype="(?:button|submit)"/, "button is missing an explicit type");
  }
});

test("frontend code has no unsafe HTML sinks or dynamic code execution", async () => {
  const files = (await readdir(path.join(webDir, "js"))).filter((name) => name.endsWith(".js"));
  for (const file of files) {
    const source = await readFile(path.join(webDir, "js", file), "utf8");
    assert.doesNotMatch(source, /\.innerHTML\s*=/, `${file} assigns innerHTML`);
    assert.doesNotMatch(source, /insertAdjacentHTML\s*\(/, `${file} inserts HTML`);
    assert.doesNotMatch(source, /document\.write\s*\(/, `${file} uses document.write`);
    assert.doesNotMatch(source, /\beval\s*\(/, `${file} uses eval`);
    assert.doesNotMatch(source, /new\s+Function\s*\(/, `${file} creates dynamic code`);
    assert.doesNotMatch(source, /\b(?:localStorage|sessionStorage)\b/, `${file} persists session material in browser storage`);
    assert.doesNotMatch(source, /document\.cookie/, `${file} reads HttpOnly session cookies`);
  }
});

test("responsive styles preserve keyboard focus and reduced-motion preferences", async () => {
  const css = await readFile(path.join(webDir, "styles.css"), "utf8");
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-reduced-motion:\s*reduce/);
  assert.match(css, /@media\s*\(max-width:\s*47rem\)/);
  assert.match(css, /@media\s+print/);
});

test("default TLS virtual server rejects no-SNI handshakes before Host routing", async () => {
  const template = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"),
    "utf8",
  );
  const entrypoint = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "entrypoint.sh"),
    "utf8",
  );
  const compose = await readFile(
    path.resolve(webDir, "..", "compose.yaml"),
    "utf8",
  );
  const kubernetesDeployment = await readFile(
    path.resolve(
      webDir,
      "..",
      "deploy",
      "kubernetes",
      "charts",
      "secure-transmission",
      "templates",
      "web-deployment.yaml",
    ),
    "utf8",
  );
  const defaultServer = template.match(
    /server\s*\{\s*listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;([\s\S]*?)\n\}/,
  );
  assert.ok(defaultServer, "default TLS server block is missing");
  assert.match(defaultServer[1], /include \/tmp\/nginx\/no-sni-policy\.conf;/);
  assert.match(entrypoint, /ALLOW_IP_NO_SNI_DEMO:-false/);
  assert.match(entrypoint, /ssl_reject_handshake on;/);
  assert.match(entrypoint, /ssl_reject_handshake off;/);
  assert.match(entrypoint, /ALLOW_IP_NO_SNI_DEMO cannot be used with the tunnel mTLS broker/);
  assert.match(entrypoint, /ALLOW_IP_NO_SNI_DEMO requires PUBLIC_FQDN to be an IPv4 literal/);
  assert.match(compose, /ALLOW_IP_NO_SNI_DEMO: \$\{ALLOW_IP_NO_SNI_DEMO:-false\}/);
  assert.match(compose, /TUNNEL_MTLS_PROXY_ENABLED: "false"/);
  assert.match(
    kubernetesDeployment,
    /- name: ALLOW_IP_NO_SNI_DEMO\s+value: "false"/,
  );
});

test("device endpoint discovery and gateway readiness stay on the dedicated mTLS SNI", async () => {
  const template = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"),
    "utf8",
  );
  for (const route of [
    "/api/v1/tunnel/endpoints",
    "/api/v1/tunnel/gateways/heartbeat",
  ]) {
    const escaped = route.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    assert.match(
      template,
      new RegExp(`location = ${escaped} \\{\\s*return 404;`),
      `${route} must be hidden by the administrator virtual server`,
    );
    assert.match(
      template,
      new RegExp(
        `location = ${escaped} \\{[\\s\\S]*?include /etc/nginx/snippets/proxy-api\\.conf;`,
      ),
      `${route} must be proxied by the dedicated mTLS virtual server`,
    );
  }
});

test("continuous device posture check-ins exist only on the certificate-verifying broker", async () => {
  const template = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"),
    "utf8",
  );
  const route = "location ~ \"^/api/v1/devices/[0-9a-fA-F-]{36}/posture/check-ins$\"";
  assert.equal(template.split(route).length - 1, 2, "posture route must have one administrator denial and one broker handler");
  const handlers = [...template.matchAll(
    /location ~ "\^\/api\/v1\/devices\/\[0-9a-fA-F-\]\{36\}\/posture\/check-ins\$" \{([\s\S]*?)\n    \}/g,
  )].map((match) => match[1]);
  assert.equal(handlers.length, 2);
  assert.ok(handlers.some((handler) => /return 404;/u.test(handler)));
  assert.ok(handlers.some((handler) => /include \/etc\/nginx\/snippets\/proxy-api\.conf;/u.test(handler)));
});

test("only the enrolled-device access journey bypasses the administrator source boundary", async () => {
  const template = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"),
    "utf8",
  );

  const generalApi = template.match(
    /location \/api\/ \{([\s\S]*?)\n    \}/,
  );
  assert.ok(generalApi, "general API location is missing");
  assert.match(generalApi[1], /include \/tmp\/nginx\/admin-portal-allow\.conf;/);
  assert.match(generalApi[1], /include \/etc\/nginx\/snippets\/proxy-api\.conf;/);

  for (const route of [
    "/access",
    "/access/",
    "/styles.css",
    "/js/access.js",
    "/js/api.js",
    "/js/dom.js",
    "/js/pqc.js",
    "/api/v1/health/ready",
    "/api/v1/pqc-evidence/latest",
    "/api/v1/device-certificates/enroll",
    "/api/v1/device-certificates/crl",
  ]) {
    const escaped = route.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const location = template.match(new RegExp(`location = ${escaped} \\{([\\s\\S]*?)\\n    \\}`));
    assert.ok(location, `exact public access dependency is missing: ${route}`);
    assert.doesNotMatch(
      location[1],
      /admin-portal-allow\.conf/,
      `${route} must remain usable from an enrolled non-administrator device`,
    );
  }

  for (const prefix of ["/api/v1/access/", "/api/v1/oidc/"]) {
    const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const location = template.match(new RegExp(`location \\^~ ${escaped} \\{([\\s\\S]*?)\\n    \\}`));
    assert.ok(location, `public access API prefix is missing: ${prefix}`);
    assert.match(location[1], /include \/etc\/nginx\/snippets\/proxy-api\.conf;/);
    assert.doesNotMatch(location[1], /admin-portal-allow\.conf/);
  }

  for (const administrativeAsset of [
    "/",
    "/index.html",
    "/tools/SecureTransmissionComputerCollector.exe",
    "/tools/computers-import-template.csv",
  ]) {
    const escaped = administrativeAsset.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const location = template.match(new RegExp(`location = ${escaped} \\{([\\s\\S]*?)\\n    \\}`));
    assert.ok(location, `administration entry point is missing: ${administrativeAsset}`);
    assert.match(location[1], /include \/tmp\/nginx\/admin-portal-allow\.conf;/);
  }
});

test("separate LAN and management listeners make the LAN route access-only", async () => {
  const template = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"),
    "utf8",
  );
  const accessServers = [...template.matchAll(/server\s*\{([\s\S]*?)\n\}/g)]
    .map((match) => match[1])
    .filter((block) => /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};/u.test(block));
  assert.equal(accessServers.length, 1, "named LAN access listener is missing or ambiguous");
  const accessServer = accessServers[0];

  assert.match(accessServer, /server_name \$\{PUBLIC_FQDN\};/);
  assert.match(accessServer, /location = \/access\/ \{/);
  assert.match(
    accessServer,
    /location = \/recovery\/ready \{[\s\S]*?X-Forwarded-For 127\.0\.0\.1;[\s\S]*?proxy_pass http:\/\/secure_transmission_api\/api\/v1\/health\/ready;/,
  );
  assert.match(accessServer, /location \^~ \/api\/v1\/access\/ \{/);
  assert.match(accessServer, /location \^~ \/api\/v1\/oidc\/ \{/);
  assert.match(accessServer, /location = \/api\/v1\/health\/ready \{/);
  assert.match(accessServer, /location = \/api\/v1\/pqc-evidence\/latest \{/);
  assert.match(accessServer, /location = \/api\/v1\/device-certificates\/enroll \{/);
  assert.match(accessServer, /location = \/api\/v1\/device-certificates\/crl \{/);
  assert.doesNotMatch(accessServer, /location = \/api\/v1\/device-certificates\/(?:renew|revoke) \{/);
  assert.match(accessServer, /location \/ \{\s*return 404;/);
  assert.doesNotMatch(accessServer, /try_files \/index\.html/);
  assert.doesNotMatch(accessServer, /location \/api\/ \{/);
  assert.doesNotMatch(accessServer, /location = \/api\/v1\/auth\/login/);
  assert.doesNotMatch(accessServer, /admin-portal-allow\.conf/);

  const publicRejectServer = [...template.matchAll(/server\s*\{([\s\S]*?)\n\}/g)]
    .map((match) => match[1])
    .find((block) => /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;/u.test(block));
  assert.ok(publicRejectServer, "default LAN TLS rejection listener is missing");
  assert.match(publicRejectServer, /include \/tmp\/nginx\/no-sni-policy\.conf;/);
  assert.match(publicRejectServer, /include \/tmp\/nginx\/edge-real-ip\.conf;/);
  assert.match(accessServer, /include \/tmp\/nginx\/edge-real-ip\.conf;/);

  const adminServers = [...template.matchAll(/server\s*\{([\s\S]*?)\n\}/g)]
    .map((match) => match[1])
    .filter((block) => /listen \$\{ADMIN_PORTAL_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};/u.test(block));
  assert.equal(adminServers.length, 1, "named administrator listener is missing or ambiguous");
  const adminServer = adminServers[0];
  assert.match(adminServer, /try_files \/index\.html =404;/);
  assert.match(adminServer, /location \/api\/ \{/);
  assert.match(adminServer, /include \/tmp\/nginx\/admin-portal-allow\.conf;/);
  assert.match(adminServer, /proxy_set_header X-Forwarded-Port \$\{ADMIN_PORTAL_PUBLIC_PORT\};/);
  assert.match(adminServer, /location = \/tools\/SecureTransmissionComputerCollector\.exe \{[\s\S]*?default_type application\/octet-stream;[\s\S]*?Content-Disposition 'attachment;/);
  assert.match(adminServer, /location \^~ \/tools\/ \{[\s\S]*?return 404;/);
  assert.match(
    adminServer,
    /location = \/api\/v1\/metrics \{[\s\S]*?include \/tmp\/nginx\/admin-portal-allow\.conf;[\s\S]*?X-Forwarded-Port \$\{ADMIN_PORTAL_PUBLIC_PORT\};/,
  );
  assert.doesNotMatch(adminServer, /location \^~ \/api\/v1\/access\//);

  const adminRejectServer = [...template.matchAll(/server\s*\{([\s\S]*?)\n\}/g)]
    .map((match) => match[1])
    .find((block) => /listen \$\{ADMIN_PORTAL_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;/u.test(block));
  assert.ok(adminRejectServer, "default administrator TLS rejection listener is missing");
  assert.match(adminRejectServer, /ssl_reject_handshake on;/);
});

test("public enrollment proxy overwrites caller forwarding and certificate headers", async () => {
  const proxy = await readFile(
    path.resolve(webDir, "..", "deploy", "nginx", "proxy-api.conf"),
    "utf8",
  );
  assert.match(proxy, /proxy_set_header Forwarded "";/);
  assert.match(proxy, /proxy_set_header X-Forwarded-For \$remote_addr;/);
  assert.match(proxy, /proxy_set_header X-Real-IP \$remote_addr;/);
  assert.match(proxy, /proxy_set_header X-ST-Client-Cert-Verified \$ssl_client_verify;/);
  assert.match(proxy, /proxy_set_header X-ST-Client-Cert \$ssl_client_escaped_cert;/);
  assert.match(proxy, /proxy_set_header X-ST-Client-Cert-Sha256 "";/);
});

test("Kubernetes presents isolated admin, enrolled-device access, and broker listeners", async () => {
  const chartRoot = path.resolve(
    webDir,
    "..",
    "deploy",
    "kubernetes",
    "charts",
    "secure-transmission",
    "templates",
  );
  const [deployment, service, policies] = await Promise.all([
    readFile(path.join(chartRoot, "web-deployment.yaml"), "utf8"),
    readFile(path.join(chartRoot, "web-service.yaml"), "utf8"),
    readFile(path.join(chartRoot, "networkpolicies.yaml"), "utf8"),
  ]);

  assert.match(deployment, /- name: ADMIN_PORTAL_LISTEN_PORT\s+value: "8446"/);
  assert.match(
    deployment,
    /- name: ADMIN_PORTAL_PUBLIC_PORT\s+value: \{\{ \.Values\.public\.httpsPort \| quote \}\}/,
  );
  assert.match(deployment, /- name: admin-https\s+containerPort: 8446\s+protocol: TCP/);
  assert.match(deployment, /- name: access-https\s+containerPort: 8443\s+protocol: TCP/);
  assert.match(deployment, /- name: TUNNEL_BROKER_LISTEN_PORT\s+value: \{\{ \.Values\.tunnelBroker\.listenPort \| quote \}\}/);
  assert.match(deployment, /- name: TUNNEL_BROKER_PUBLIC_PORT\s+value: \{\{ \.Values\.tunnelBroker\.publicPort \| quote \}\}/);
  assert.match(deployment, /- name: broker-https\s+containerPort: \{\{ \.Values\.tunnelBroker\.listenPort \}\}\s+protocol: TCP/);
  assert.match(service, /targetPort: admin-https/);
  assert.match(service, /name: secure-transmission-access[\s\S]*?targetPort: access-https/);
  assert.match(service, /nodePort: \{\{ \.Values\.accessIngress\.nodePort \}\}/);
  assert.match(service, /name: secure-transmission-broker[\s\S]*?targetPort: broker-https/);
  assert.match(service, /nodePort: \{\{ \.Values\.tunnelBroker\.ingress\.nodePort \}\}/);

  const webIngress = policies.match(
    /name: allow-web-ingress([\s\S]*?)\n---/,
  );
  assert.ok(webIngress, "web ingress NetworkPolicy is missing");
  assert.match(webIngress[1], /- port: 8443\s+protocol: TCP/);
  assert.match(webIngress[1], /- port: 8446\s+protocol: TCP/);
  assert.match(webIngress[1], /- port: \{\{ \.Values\.tunnelBroker\.listenPort \}\}\s+protocol: TCP/);
});

test("Kubernetes edge PROXY v2 restores client IP only from commissioned load balancers", async () => {
  const [template, entrypoint, compose, deployment] = await Promise.all([
    readFile(path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"), "utf8"),
    readFile(path.resolve(webDir, "..", "deploy", "nginx", "entrypoint.sh"), "utf8"),
    readFile(path.resolve(webDir, "..", "compose.yaml"), "utf8"),
    readFile(
      path.resolve(webDir, "..", "deploy", "kubernetes", "charts", "secure-transmission", "templates", "web-deployment.yaml"),
      "utf8",
    ),
  ]);

  assert.match(template, /listen \$\{ADMIN_PORTAL_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\}/);
  assert.match(template, /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\}/);
  assert.match(template, /listen \$\{TUNNEL_BROKER_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\}/);
  assert.match(template, /include \/tmp\/nginx\/edge-real-ip\.conf;/);
  assert.match(entrypoint, /EDGE_PROXY_PROTOCOL_ENABLED:-false/);
  assert.match(entrypoint, /EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER=proxy_protocol/);
  assert.match(entrypoint, /set_real_ip_from %s/);
  assert.match(entrypoint, /real_ip_header proxy_protocol/);
  assert.match(entrypoint, /must not trust all IPv4 sources/);
  assert.match(entrypoint, /non-canonical IPv4 CIDR/);
  assert.match(compose, /EDGE_PROXY_PROTOCOL_ENABLED: "false"/);
  assert.match(deployment, /- name: EDGE_PROXY_PROTOCOL_ENABLED[\s\S]*?\.Values\.edgeProxyProtocol\.enabled/);
  assert.match(deployment, /- name: EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS[\s\S]*?\.Values\.networkPolicy\.ingressAllowedCidrs/);
});

test("the exact access download route streams only on the enrolled-device listener", async () => {
  const [template, downloadProxy, dockerfile] = await Promise.all([
    readFile(path.resolve(webDir, "..", "deploy", "nginx", "site.conf.template"), "utf8"),
    readFile(path.resolve(webDir, "..", "deploy", "nginx", "proxy-download.conf"), "utf8"),
    readFile(path.resolve(webDir, "..", "Dockerfile"), "utf8"),
  ]);
  const accessStart = template.indexOf("# LAN-facing enrolled-device browser surface.");
  const accessEnd = template.indexOf("# Kubernetes presents the broker", accessStart);
  assert.ok(accessStart >= 0 && accessEnd > accessStart, "enrolled-device virtual server markers are missing");
  const accessServer = template.slice(accessStart, accessEnd);
  const exact = accessServer.match(/location = \/api\/v1\/access\/download \{([\s\S]*?)\n    \}/);
  assert.ok(exact, "the access listener needs an exact download location");
  assert.match(exact[1], /limit_req zone=api_per_ip burst=10 nodelay;/);
  assert.match(exact[1], /include \/etc\/nginx\/snippets\/proxy-download\.conf;/);
  assert.doesNotMatch(exact[1], /admin-portal-allow\.conf/);
  assert.equal(template.match(/location = \/api\/v1\/access\/download/g)?.length, 1);
  assert.match(downloadProxy, /proxy_request_buffering off;/);
  assert.match(downloadProxy, /proxy_buffering off;/);
  assert.match(downloadProxy, /proxy_max_temp_file_size 0;/);
  assert.match(downloadProxy, /proxy_read_timeout 300s;/);
  assert.match(downloadProxy, /send_timeout 300s;/);
  assert.match(downloadProxy, /proxy_set_header X-ST-Client-Cert "";/);
  assert.match(dockerfile, /COPY --chown=10001:10001 deploy\/nginx\/proxy-download\.conf \/etc\/nginx\/snippets\/proxy-download\.conf/);
});

test("the access journey shows device-bound download integrity details after success", async () => {
  const [api, access, styles] = await Promise.all([
    readFile(path.join(webDir, "js", "api.js"), "utf8"),
    readFile(path.join(webDir, "js", "access.js"), "utf8"),
    readFile(path.join(webDir, "styles.css"), "utf8"),
  ]);
  assert.match(api, /DEFAULT_DOWNLOAD_TIMEOUT_MS = 5 \* 60_000/);
  assert.match(api, /x-content-sha256/);
  assert.match(api, /x-client-package-scope/);
  assert.match(api, /blob\.size !== sizeBytes/);
  assert.match(api, /return \{ blob, fileName, sha256, sizeBytes, scope \}/);
  assert.match(access, /result\.scope !== "device"/);
  assert.match(access, /Downloaded package details/);
  assert.match(access, /This approved computer only/);
  assert.match(access, /Server-verified SHA-256/);
  assert.match(styles, /\.access-download__receipt/);
});

test("web package remains zero-dependency", async () => {
  const manifest = JSON.parse(await readFile(path.join(webDir, "package.json"), "utf8"));
  assert.equal(manifest.private, true);
  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.devDependencies, undefined);
});
