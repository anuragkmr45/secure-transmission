import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

import { validateConfigText } from "../internal/config/loader.js";
import { NativeTlsConfigError, renderNativeTlsConfig } from "../internal/native/configs.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfigPath = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const validProdConfig = readFileSync(validConfigPath, "utf8");

test("PostgreSQL native helper emits verify-full DSN and mTLS options", () => {
  const result = renderNativeTlsConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "postgres",
    host: "postgres.prod.infra.local",
    database: "signage",
    username: "signage_app",
  });

  assert.equal(result.target, "postgres");
  assert.equal(result.diagnostics.clientCertificateRequired, true);
  assert.match(result.config.dsn, /^postgresql:\/\/signage_app@postgres\.prod\.infra\.local:5432\/signage\?sslmode=verify-full$/);
  assert.equal(result.config.libpq.sslmode, "verify-full");
  assert.equal(result.config.libpq.sslrootcert, "/etc/hexshield/trust/onprem-root.pem");
  assert.equal(result.config.libpq.sslcert, "/etc/hexshield/certs/signage-api-client.crt");
  assert.equal(result.config.libpq.sslkey, "/etc/hexshield/private/signage-api-client.key");
  assert.equal(result.config.nodePostgres.ssl.rejectUnauthorized, true);
  assert.equal(result.config.nodePostgres.ssl.minVersion, "TLSv1.3");
  assertNoRawSecretLeakage(JSON.stringify(result));
});

test("PostgreSQL native helper rejects non verify-full sslmode values", () => {
  for (const sslmode of ["disable", "prefer", "require", "verify-ca"]) {
    assert.throws(
      () => renderNativeTlsConfig({
        hexShieldConfig: validHexShieldDocument(),
        target: "postgres",
        host: "postgres.prod.infra.local",
        sslmode,
      }),
      (error) => {
        assert.ok(error instanceof NativeTlsConfigError);
        assert.equal(error.code, "native_postgres_verify_full_required");
        assertNoRawSecretLeakage(JSON.stringify(error.toJSON()));
        return true;
      },
    );
  }
});

test("Valkey native helper emits rediss settings and rejects plaintext scheme", () => {
  const result = renderNativeTlsConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "valkey",
    endpointUrl: "rediss://valkey.prod.infra.local:6379/2",
  });

  assert.equal(result.config.uri, "rediss://valkey.prod.infra.local:6379/2");
  assert.equal(result.config.nodeRedis.socket.tls, true);
  assert.equal(result.config.nodeRedis.socket.rejectUnauthorized, true);
  assert.equal(result.config.nodeRedis.socket.certFile, "/etc/hexshield/certs/signage-api-client.crt");

  assert.throws(
    () => renderNativeTlsConfig({
      hexShieldConfig: validHexShieldDocument(),
      target: "valkey",
      endpointUrl: "redis://valkey.prod.infra.local:6379/0",
    }),
    (error) => {
      assert.ok(error instanceof NativeTlsConfigError);
      assert.equal(error.code, "native_endpoint_plaintext_forbidden");
      return true;
    },
  );
});

test("MinIO/S3 native helper emits HTTPS endpoint and rejects HTTP", () => {
  const result = renderNativeTlsConfig({
    hexShieldConfig: validHexShieldDocument(),
    target: "minio",
    endpointUrl: "https://minio.prod.infra.local:9000",
  });

  assert.equal(result.config.endpoint, "https://minio.prod.infra.local:9000");
  assert.equal(result.config.minioJs.useSSL, true);
  assert.equal(result.config.minioJs.transportTls.rejectUnauthorized, true);
  assert.equal(result.config.awsSdkEndpoint, "https://minio.prod.infra.local:9000");

  assert.throws(
    () => renderNativeTlsConfig({
      hexShieldConfig: validHexShieldDocument(),
      target: "minio",
      endpointUrl: "http://minio.prod.infra.local:9000",
    }),
    (error) => {
      assert.ok(error instanceof NativeTlsConfigError);
      assert.equal(error.code, "native_endpoint_plaintext_forbidden");
      return true;
    },
  );
});

test("NATS and MQTT native helpers emit TLS/mTLS settings and reject plaintext schemes", () => {
  const config = validHexShieldDocument();
  const nats = renderNativeTlsConfig({
    hexShieldConfig: config,
    target: "nats",
    endpointUrl: "tls://nats.prod.infra.local:4222",
  });
  const mqtt = renderNativeTlsConfig({
    hexShieldConfig: config,
    target: "mqtt",
    endpointUrl: "mqtts://mqtt.prod.infra.local:8883",
  });

  assert.deepEqual(nats.config.servers, ["tls://nats.prod.infra.local:4222"]);
  assert.equal(nats.config.natsJs.tls.certFile, "/etc/hexshield/certs/signage-api-client.crt");
  assert.equal(nats.config.natsJs.tls.rejectUnauthorized, true);
  assert.equal(mqtt.config.url, "mqtts://mqtt.prod.infra.local:8883");
  assert.equal(mqtt.config.mqttJs.tls.keyFile, "/etc/hexshield/private/signage-api-client.key");
  assert.equal(mqtt.config.mqttJs.tls.rejectUnauthorized, true);

  assert.throws(
    () => renderNativeTlsConfig({
      hexShieldConfig: config,
      target: "nats",
      endpointUrl: "nats://nats.prod.infra.local:4222",
    }),
    (error) => {
      assert.ok(error instanceof NativeTlsConfigError);
      assert.equal(error.code, "native_endpoint_plaintext_forbidden");
      return true;
    },
  );
  assert.throws(
    () => renderNativeTlsConfig({
      hexShieldConfig: config,
      target: "mqtt",
      endpointUrl: "mqtt://mqtt.prod.infra.local:1883",
    }),
    (error) => {
      assert.ok(error instanceof NativeTlsConfigError);
      assert.equal(error.code, "native_endpoint_plaintext_forbidden");
      return true;
    },
  );
});

test("db-native-tls profile can emit CA-only PostgreSQL settings", () => {
  const result = renderNativeTlsConfig({
    hexShieldConfig: dbNativeTlsDocument(),
    target: "postgres",
    host: "postgres.prod.infra.local",
    database: "signage",
  });

  assert.equal(result.diagnostics.clientCertificateRequired, false);
  assert.equal(result.config.libpq.sslrootcert, "/etc/hexshield/trust/onprem-root.pem");
  assert.equal(result.config.libpq.sslcert, undefined);
  assert.equal(result.config.libpq.sslkey, undefined);
  assert.equal(result.config.nodePostgres.ssl.certFile, undefined);
  assert.equal(result.config.nodePostgres.ssl.rejectUnauthorized, true);
});

test("developer can generate PostgreSQL native settings through CLI", () => {
  const output = execFileSync(process.execPath, [
    cli,
    "native",
    "postgres",
    "--config",
    validConfigPath,
    "--host",
    "postgres.prod.infra.local",
    "--database",
    "signage",
    "--username",
    "signage_app",
    "--json",
  ], { encoding: "utf8" });

  const body = JSON.parse(output);
  assert.equal(body.ok, true);
  assert.equal(body.command, "native postgres");
  assert.equal(body.result.config.libpq.sslmode, "verify-full");
  assert.equal(body.result.config.nodePostgres.ssl.rejectUnauthorized, true);
  assert.equal(body.result.diagnostics.liveConnectionAttempted, false);
  assertNoRawSecretLeakage(output);
});

test("native CLI rejects raw credential flags with safe error output", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "native",
    "minio",
    "--config",
    validConfigPath,
    "--host",
    "minio.prod.infra.local",
    "--secret-key",
  ], { encoding: "utf8" });

  assert.equal(result.status, 2);
  const body = JSON.parse(result.stderr);
  assert.equal(body.ok, false);
  assert.equal(body.error.code, "native_cli_usage_error");
  assert.match(body.error.message, /raw credentials/);
  assertNoRawSecretLeakage(`${result.stdout}\n${result.stderr}`);
});

function validHexShieldDocument() {
  const validation = validateConfigText(validProdConfig);
  assert.equal(validation.valid, true);
  return validation.config;
}

function dbNativeTlsDocument() {
  const validation = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: reporting-api
  environment: prod
  profile: db-native-tls
  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
  tls_policy:
    min_version: TLS1.3
    verify_server_name: true
    production_http_allowed: false
`);
  assert.equal(validation.valid, true);
  return validation.config;
}

function assertNoRawSecretLeakage(output) {
  const rawDns01Marker = "raw-" + "acme-dns01-value";
  assert.doesNotMatch(output, /BEGIN [A-Z ]*PRIVATE KEY/);
  assert.doesNotMatch(output, /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(output, /Bearer\s+eyJ[A-Za-z0-9_-]+/);
  assert.doesNotMatch(output, new RegExp(rawDns01Marker, "i"));
  assert.doesNotMatch(output, /access[_-]?key\s*[:=]\s*(?!\[REDACTED\])/i);
  assert.doesNotMatch(output, /secret[_-]?key\s*[:=]\s*(?!\[REDACTED\])/i);
}
