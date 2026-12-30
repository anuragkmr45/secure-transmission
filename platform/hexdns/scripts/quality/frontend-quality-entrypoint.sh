#!/bin/sh
set -eu
umask 077

readonly CONSOLE_DIR=/workspace/hexdns-console
readonly VERSION_FILE=/workspace/VERSION
readonly ARTIFACT_ROOT=/artifacts
readonly USERNAME_FILE=/run/secrets/hexdns-e2e-admin-username
readonly PASSWORD_FILE=/run/secrets/hexdns-e2e-admin-password
DISCOVERED_COUNT_FILE="$ARTIFACT_ROOT/playwright-discovered-count.txt"

fail() {
  printf 'frontend-quality: ERROR: %s\n' "$*" >&2
  exit 2
}

[ "$#" -eq 1 ] || fail "exactly one operation is required"
operation=$1
case "$operation" in
  preflight|build|lint|playwright-prepare|contract) ;;
  *) fail "unsupported operation" ;;
esac

[ "${HEXDNS_FRONTEND_QUALITY_CONTAINER:-}" = true ] \
  || fail "quality-container identity is missing"
[ -f "$VERSION_FILE" ] && [ ! -L "$VERSION_FILE" ] \
  || fail "canonical VERSION is missing or invalid"
version=$(sed -n '1p' "$VERSION_FILE")
printf '%s\n' "$version" | cmp -s - "$VERSION_FILE" \
  || fail "canonical VERSION must be one newline-terminated line"
[ "${HEXDNS_PRODUCT_VERSION:-}" = "$version" ] \
  || fail "product version does not match the image source"
[ "${VITE_HEXDNS_APP_VERSION:-}" = "$version" ] \
  || fail "console version does not match the image source"
[ "$(bun --version)" = 1.3.5 ] || fail "unexpected Bun version"
[ "$(./node_modules/.bin/playwright --version)" = "Version 1.60.0" ] \
  || fail "unexpected Playwright version"
[ -d "$PLAYWRIGHT_BROWSERS_PATH" ] \
  || fail "Playwright browser directory is unavailable"
[ -x /usr/bin/tar ] || fail "artifact archive tool is unavailable"
[ -d "$ARTIFACT_ROOT" ] && [ ! -L "$ARTIFACT_ROOT" ] \
  || fail "artifact root is missing or invalid"
[ -w "$ARTIFACT_ROOT" ] || fail "artifact root is not writable"
export E2E_ARTIFACT_ROOT="$ARTIFACT_ROOT"

cd "$CONSOLE_DIR"
[ -d src ] && [ ! -L src ] && [ -x src ] \
  || fail "frontend source directory is not traversable"
for required_source in src/router.tsx src/routeTree.gen.ts; do
  [ -f "$required_source" ] && [ ! -L "$required_source" ] && [ -r "$required_source" ] \
    || fail "required frontend source is missing or unreadable"
done

case "$operation" in
  preflight)
    printf 'frontend-quality: PASS preflight version=%s bun=1.3.5 playwright=1.60.0\n' "$version"
    ;;
  build)
    rm -rf -- "$ARTIFACT_ROOT/dist"
    rm -f -- "$ARTIFACT_ROOT/build-summary.json"
    bun run test:bff
    bun run build -- --outDir "$ARTIFACT_ROOT/dist"
    [ -f "$ARTIFACT_ROOT/dist/server/server.js" ] \
      || fail "frontend build did not produce its server entry"
    csp_test_dist="$CONSOLE_DIR/node_modules/.vite-temp/hexdns-csp-test-dist"
    rm -rf -- "$csp_test_dist"
    cp -R "$ARTIFACT_ROOT/dist" "$csp_test_dist"
    if HEXDNS_SSR_BUILD_PATH="$csp_test_dist/server/server.js" \
      bun run test:ssr-security; then
      :
    else
      status=$?
      rm -rf -- "$csp_test_dist"
      exit "$status"
    fi
    rm -rf -- "$csp_test_dist"
    find "$ARTIFACT_ROOT/dist/client" -type f -name '*.js' -print -quit | grep -q . \
      || fail "frontend build did not produce client JavaScript"
    grep -R -F -l --include='*.js' -- "$version" "$ARTIFACT_ROOT/dist/client" >/dev/null 2>&1 \
      || fail "frontend client build does not contain the canonical product version"
    node --input-type=module - "$ARTIFACT_ROOT/dist" \
      "$ARTIFACT_ROOT/build-summary.json" "$version" <<'JS'
      import { readdirSync, writeFileSync } from "node:fs";
      import { join } from "node:path";
      const files = [];
      const visit = (directory) => {
        for (const entry of readdirSync(directory, { withFileTypes: true })) {
          const path = join(directory, entry.name);
          if (entry.isDirectory()) visit(path);
          else if (entry.isFile() && entry.name.endsWith(".js")) files.push(path);
        }
      };
      visit(join(process.argv[2], "client"));
      if (files.length === 0) throw new Error("frontend build summary found no client JavaScript");
      const summary = {
        status: "pass",
        productVersion: process.argv[4],
        serverEntry: true,
        clientJavaScript: true,
        compiledProductVersion: true,
        clientJavaScriptFiles: files.length,
      };
      writeFileSync(process.argv[3], `${JSON.stringify(summary)}\n`, { mode: 0o600 });
JS
    printf 'frontend-quality: PASS build version=%s\n' "$version"
    ;;
  lint)
    rm -f -- "$ARTIFACT_ROOT/eslint-results.json" "$ARTIFACT_ROOT/eslint-summary.json"
    bun run lint -- --format json --output-file "$ARTIFACT_ROOT/eslint-results.json"
    node --input-type=module - "$ARTIFACT_ROOT/eslint-results.json" \
      "$ARTIFACT_ROOT/eslint-summary.json" <<'JS'
      import { readFileSync, writeFileSync } from "node:fs";
      const results = JSON.parse(readFileSync(process.argv[2], "utf8"));
      if (!Array.isArray(results) || results.length === 0) throw new Error("ESLint selected no files");
      const summary = results.reduce(
        (value, result) => ({
          files: value.files + 1,
          errors: value.errors + result.errorCount,
          warnings: value.warnings + result.warningCount,
        }),
        { files: 0, errors: 0, warnings: 0 },
      );
      writeFileSync(process.argv[3], `${JSON.stringify(summary)}\n`, { mode: 0o600 });
      if (summary.errors !== 0) {
        throw new Error("ESLint reported errors");
      }
JS
    printf '%s\n' 'frontend-quality: PASS lint'
    ;;
  playwright-prepare)
    rm -f -- "$ARTIFACT_ROOT/playwright-list.txt" \
      "$ARTIFACT_ROOT/playwright-discovered-count.txt" \
      "$ARTIFACT_ROOT/playwright-results.json" \
      "$ARTIFACT_ROOT/browser-self-check.json"
    bun run e2e:full-contract -- --list >"$ARTIFACT_ROOT/playwright-list.txt" 2>&1
    rm -f -- "$ARTIFACT_ROOT/playwright-results.json"
    grep -Eq 'Total: [1-9][0-9]* tests? in [1-9][0-9]* files?' "$ARTIFACT_ROOT/playwright-list.txt" \
      || fail "Playwright contract discovery returned no tests"
    node --input-type=module - "$ARTIFACT_ROOT/playwright-list.txt" \
      "$ARTIFACT_ROOT/playwright-discovered-count.txt" <<'JS'
      import { readFileSync, writeFileSync } from "node:fs";
      const body = readFileSync(process.argv[2], "utf8");
      const match = body.match(/Total:\s+([1-9][0-9]*)\s+tests?\s+in\s+[1-9][0-9]*\s+files?/);
      if (!match) throw new Error("invalid Playwright discovery summary");
      writeFileSync(process.argv[3], `${match[1]}\n`, { mode: 0o600 });
JS
    node --input-type=module - "$ARTIFACT_ROOT/browser-self-check.json" <<'JS'
      import { chromium } from "playwright";
      import { writeFileSync } from "node:fs";
      const browser = await chromium.launch({headless: true});
      const page = await browser.newPage();
      await page.setContent("<title>HexDNS frontend quality</title>");
      if ((await page.title()) !== "HexDNS frontend quality") throw new Error("browser title mismatch");
      const executablePath = chromium.executablePath();
      const revision = executablePath.match(/\/chromium-([0-9]+)\//)?.[1];
      if (!revision) throw new Error("Chromium revision is unavailable");
      const evidence = {
        productVersion: process.env.HEXDNS_PRODUCT_VERSION,
        bun: "1.3.5",
        playwright: "1.60.0",
        platform: `${process.platform}/${process.arch}`,
        chromiumRevision: revision,
        chromiumVersion: browser.version(),
      };
      await browser.close();
      writeFileSync(process.argv[2], `${JSON.stringify(evidence)}\n`, { mode: 0o600 });
JS
    printf '%s\n' 'frontend-quality: PASS playwright-prepare'
    ;;
  contract)
    [ "${CI:-}" = true ] || fail "contract execution requires CI=true"
    [ "${E2E_PACKAGE_RUNNER:-}" = bun ] \
      || fail "contract execution requires the Bun package runner"
    [ -n "${E2E_API_BASE_URL:-}" ] \
      || fail "contract execution requires a Manager URL"
    case "$E2E_API_BASE_URL" in
      http://manager-api:8080|https://manager-api:8443) ;;
      *) fail "contract Manager URL must use the isolated Manager service" ;;
    esac
    for secret_file in "$USERNAME_FILE" "$PASSWORD_FILE"; do
      [ -f "$secret_file" ] && [ ! -L "$secret_file" ] && [ -r "$secret_file" ] \
        || fail "required E2E credential file is unavailable"
    done
    [ -z "${E2E_ADMIN_USERNAME:-}" ] && [ -z "${E2E_ADMIN_PASSWORD:-}" ] \
      || fail "raw E2E credentials are forbidden in the container environment"
    if [ -n "${E2E_DISCOVERED_COUNT_FILE:-}" ]; then
      [ "$E2E_DISCOVERED_COUNT_FILE" = \
        /prepared-artifacts/playwright-discovered-count.txt ] \
        || fail "contract discovery handoff path is invalid"
      DISCOVERED_COUNT_FILE="$E2E_DISCOVERED_COUNT_FILE"
    fi
    [ -f "$DISCOVERED_COUNT_FILE" ] && [ ! -L "$DISCOVERED_COUNT_FILE" ] \
      && [ -r "$DISCOVERED_COUNT_FILE" ] \
      || fail "contract discovery handoff is unavailable"
    export E2E_ADMIN_USERNAME_FILE="$USERNAME_FILE"
    export E2E_ADMIN_PASSWORD_FILE="$PASSWORD_FILE"
    export E2E_ROUTE_ARTIFACT_DIR="$ARTIFACT_ROOT/e2e-artifacts"
    rm -f -- "$ARTIFACT_ROOT/playwright-results.json"
    bun run e2e:full-contract
    rm -f -- "$ARTIFACT_ROOT/playwright-summary.json"
    node --input-type=module - "$DISCOVERED_COUNT_FILE" \
      "$ARTIFACT_ROOT/playwright-results.json" \
      "$ARTIFACT_ROOT/playwright-summary.json" <<'JS'
      import { readFileSync, writeFileSync } from "node:fs";
      const discovered = Number.parseInt(readFileSync(process.argv[2], "utf8").trim(), 10);
      const report = JSON.parse(readFileSync(process.argv[3], "utf8"));
      const stats = report.stats;
      if (!Number.isSafeInteger(discovered) || discovered <= 0 || !stats) {
        throw new Error("invalid Playwright contract evidence");
      }
      for (const name of ["expected", "skipped", "unexpected", "flaky"]) {
        if (!Number.isSafeInteger(stats[name]) || stats[name] < 0) {
          throw new Error(`invalid Playwright ${name} count`);
        }
      }
      const executed = stats.expected + stats.skipped + stats.unexpected + stats.flaky;
      if (
        stats.expected <= 0 ||
        stats.skipped !== 0 ||
        stats.unexpected !== 0 ||
        stats.flaky !== 0 ||
        executed !== discovered
      ) {
        throw new Error("Playwright contract result counts do not match discovery");
      }
      const summary = {
        status: "pass",
        discovered,
        expected: stats.expected,
        executed,
        skipped: stats.skipped,
        unexpected: stats.unexpected,
        flaky: stats.flaky,
      };
      writeFileSync(process.argv[4], `${JSON.stringify(summary)}\n`, { mode: 0o600 });
JS
    printf '%s\n' 'frontend-quality: PASS contract'
    ;;
esac
