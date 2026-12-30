import 'reflect-metadata';
import { generateKeyPairSync, webcrypto } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  PemConverter,
  X509CertificateGenerator,
} from '@peculiar/x509';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function productionEnvironment(): NodeJS.ProcessEnv {
  const directory = mkdtempSync(join(tmpdir(), 'secure-transmission-config-'));
  directories.push(directory);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const files = {
    session: join(directory, 'session'),
    field: join(directory, 'field'),
    database: join(directory, 'database'),
    privateKey: join(directory, 'policy-private.pem'),
    publicKey: join(directory, 'policy-public.pem'),
  };
  writeFileSync(files.session, 's'.repeat(48));
  writeFileSync(files.field, 'f'.repeat(48));
  writeFileSync(files.database, 'd'.repeat(32));
  writeFileSync(files.privateKey, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(files.publicKey, publicKey.export({ type: 'spki', format: 'pem' }));
  return {
    NODE_ENV: 'production', PUBLIC_BASE_URL: 'https://registry.campus.internal',
    SESSION_SECRET_FILE: files.session, FIELD_ENCRYPTION_KEY_FILE: files.field,
    DATABASE_HOST: 'database', DATABASE_NAME: 'secure_transmission', DATABASE_USER: 'secure_transmission',
    DATABASE_PASSWORD_FILE: files.database, DATABASE_SSL: 'disable',
    POLICY_SIGNING_PRIVATE_KEY_FILE: files.privateKey, POLICY_SIGNING_PUBLIC_KEY_FILE: files.publicKey,
    POLICY_SIGNING_KEY_ID: 'policy-2026',
    APPLICATION_RUNTIME_REQUIRE_HEXSHIELD: 'true',
    APPLICATION_RUNTIME_REQUIRE_HEXDNS: 'true',
    RELEASE_ARTIFACT_SIGNING_FORMAT: 'v2',
    RELEASE_ARTIFACT_ML_DSA65_KEY_ID: 'release-ml-dsa-2026',
    RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON: '["/usr/local/bin/st-ml-dsa65-provider"]',
  };
}

function withTunnelBroker(environment: NodeJS.ProcessEnv, reusePolicyKey = false): NodeJS.ProcessEnv {
  const directory = directories.at(-1)!;
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const { privateKey: firewallPrivateKey, publicKey: firewallPublicKey } = generateKeyPairSync('ed25519');
  const tunnelPrivate = join(directory, 'tunnel-private.pem');
  const tunnelPublic = join(directory, 'tunnel-public.pem');
  const firewallPrivate = join(directory, 'firewall-private.pem');
  const firewallPublic = join(directory, 'firewall-public.pem');
  writeFileSync(tunnelPrivate, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(tunnelPublic, publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(firewallPrivate, firewallPrivateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(firewallPublic, firewallPublicKey.export({ type: 'spki', format: 'pem' }));
  return {
    ...environment,
    TUNNEL_BROKER_ENABLED: 'true',
    TUNNEL_BROKER_PUBLIC_ORIGIN: 'https://broker.registry.campus.internal',
    TUNNEL_ASSERTION_PRIVATE_KEY_FILE: reusePolicyKey ? environment.POLICY_SIGNING_PRIVATE_KEY_FILE : tunnelPrivate,
    TUNNEL_ASSERTION_PUBLIC_KEY_FILE: reusePolicyKey ? environment.POLICY_SIGNING_PUBLIC_KEY_FILE : tunnelPublic,
    TUNNEL_ASSERTION_SIGNING_KEY_ID: 'tunnel-assertion-2026',
    TUNNEL_ASSERTION_SIGNING_FORMAT: 'v2',
    TUNNEL_ASSERTION_ACCEPTANCE_MODE: 'ga',
    TUNNEL_ASSERTION_ML_DSA65_KEY_ID: 'tunnel-assertion-ml-dsa-2026',
    TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS:
      'tunnel-assertion-ml-dsa-2026,tunnel-assertion-ml-dsa-next-2026',
    TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON: '["/usr/local/bin/st-ml-dsa65-provider"]',
    FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE: firewallPrivate,
    FIREWALL_POLICY_SIGNING_PUBLIC_KEY_FILE: firewallPublic,
    FIREWALL_POLICY_SIGNING_KEY_ID: 'firewall-policy-2026',
    TUNNEL_GATEWAY_IDS: 'gateway-rack-a-01,gateway-rack-b-01',
    TUNNEL_GATEWAY_POOLS: 'gateway-rack-a-01=10.90.10.0/24,gateway-rack-b-01=10.90.11.0/24',
    TUNNEL_GATEWAY_PROTECTED_NETWORKS:
      'gateway-rack-a-01=10.80.0.0/24,gateway-rack-b-01=10.80.0.0/24',
    TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS:
      'gateway-rack-a-01=10.80.0.53,gateway-rack-b-01=10.80.0.53',
    TUNNEL_GATEWAY_ENDPOINTS:
      'gateway-rack-a-01=ikev2://10.20.50.11,'
      + 'gateway-rack-b-01=ikev2://10.20.50.12',
  };
}

function withOidcSessionBridge(environment: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const directory = directories.at(-1)!;
  const jwksPath = join(directory, 'oidc-session-jwks.json');
  writeFileSync(jwksPath, JSON.stringify({
    keys: [{
      kty: 'OKP',
      crv: 'Ed25519',
      kid: 'oidc-session-test',
      x: '11qYAYdk4nLEWL45rJWJwcSIBGZkx3E8ByQMy-pgVIs',
    }],
  }));
  return {
    ...environment,
    OIDC_SESSION_BRIDGE_ENABLED: 'true',
    OIDC_SESSION_ISSUER: 'https://idp.campus.internal/',
    OIDC_SESSION_JWKS_FILE: jwksPath,
    OIDC_SESSION_ID_TOKEN_AUDIENCE: 'secure-transmission-client',
    OIDC_SESSION_ACCESS_TOKEN_AUDIENCE: 'secure-transmission-api',
  };
}

async function withDeviceCertificateCa(
  environment: NodeJS.ProcessEnv,
  notBefore = new Date(Date.now() - 60_000),
): Promise<NodeJS.ProcessEnv> {
  const directory = directories.at(-1)!;
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name: 'CN=Secure Transmission Device CA',
    keys,
    signingAlgorithm: algorithm,
    notBefore,
    notAfter: new Date(Date.now() + 365 * 86_400_000),
    extensions: [
      new BasicConstraintsExtension(true, 0, true),
      new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
    ],
  });
  const privateKeyDer = await webcrypto.subtle.exportKey('pkcs8', keys.privateKey);
  const certificatePath = join(directory, 'device-ca.pem');
  const privateKeyPath = join(directory, 'device-ca-key.pem');
  const bootstrapSecretPath = join(directory, 'device-bootstrap-hmac-secret');
  writeFileSync(certificatePath, certificate.toString('pem'));
  writeFileSync(privateKeyPath, PemConverter.encode(privateKeyDer, 'PRIVATE KEY'));
  writeFileSync(bootstrapSecretPath, 'b'.repeat(48));
  return {
    ...environment,
    DEVICE_CERTIFICATE_CA_ENABLED: 'true',
    DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE: certificatePath,
    DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE: privateKeyPath,
    DEVICE_CERTIFICATE_CA_KEY_ID: 'device-ca-2026',
    DEVICE_CERTIFICATE_BOOTSTRAP_HMAC_SECRET_FILE: bootstrapSecretPath,
  };
}

describe('production configuration fail-closed behavior', () => {
  it('rejects a device CA that is not yet valid', async () => {
    const environment = await withDeviceCertificateCa(
      productionEnvironment(), new Date(Date.now() + 86_400_000),
    );
    expect(() => loadConfig(environment)).toThrow(/CA_CERTIFICATE_FILE is not yet valid/u);
  });

  it('requires HexShield and HexDNS runtime authority in production', () => {
    const environment = productionEnvironment();
    expect(() => loadConfig({
      ...environment,
      APPLICATION_RUNTIME_REQUIRE_HEXSHIELD: 'false',
      APPLICATION_RUNTIME_REQUIRE_HEXDNS: 'false',
    })).toThrow(/Production requires APPLICATION_RUNTIME_REQUIRE_HEXSHIELD=true/u);
  });

  it('loads verify-full PostgreSQL TLS with a pinned server identity', () => {
    const environment = productionEnvironment();
    const databaseCa = join(directories.at(-1)!, 'database-ca.pem');
    writeFileSync(databaseCa, 'commissioned-database-ca');
    const config = loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_CA_FILE: databaseCa,
      DATABASE_SSL_SERVER_NAME: 'database.service.internal',
    });
    expect(config.database.ssl).toMatchObject({
      rejectUnauthorized: true,
      ca: 'commissioned-database-ca',
      servername: 'database.service.internal',
    });
  });

  it('requires V2 release artifact signing in production', () => {
    const environment = productionEnvironment();
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      RELEASE_ARTIFACT_SIGNING_FORMAT: 'legacy',
    })).toThrow(/Production requires RELEASE_ARTIFACT_SIGNING_FORMAT=v2/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      RELEASE_ARTIFACT_ML_DSA65_KEY_ID: '',
    })).toThrow(/RELEASE_ARTIFACT_ML_DSA65_KEY_ID/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON: 'not-json',
    })).toThrow(/JSON string array/u);

    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
    }).releaseArtifactSigning).toEqual({
      format: 'v2',
      mlDsa65KeyId: 'release-ml-dsa-2026',
      mlDsa65ProviderCommand: '["/usr/local/bin/st-ml-dsa65-provider"]',
    });
  });

  it('never permits secure session cookies to be disabled', () => {
    const environment = productionEnvironment();
    expect(() => loadConfig({ ...environment, COOKIE_SECURE: 'false' })).toThrow(/COOKIE_SECURE cannot be disabled/u);
    expect(loadConfig({ ...environment, COOKIE_SECURE: 'true' }).cookieSecure).toBe(true);
  });

  it('loads fail-closed external application runtime authority settings', () => {
    const environment = productionEnvironment();
    const config = loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      APPLICATION_RUNTIME_REQUIRE_HEXSHIELD: 'true',
      APPLICATION_RUNTIME_REQUIRE_HEXDNS: 'true',
      APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS: '180',
    });
    expect(config.externalApplicationRuntime).toEqual({
      requireHexShield: true,
      requireHexDns: true,
      maximumSnapshotAgeSeconds: 180,
    });

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      APPLICATION_RUNTIME_REQUIRE_HEXSHIELD: 'false',
      APPLICATION_RUNTIME_REQUIRE_HEXDNS: 'true',
    })).toThrow(/requires APPLICATION_RUNTIME_REQUIRE_HEXSHIELD=true/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      APPLICATION_RUNTIME_REQUIRE_HEXSHIELD: 'true',
      APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS: '10',
    })).toThrow(/between 30 and 3600/u);
  });

  it('accepts only an optional exact HTTPS administrator portal origin', () => {
    const environment = productionEnvironment();
    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
    }).adminPortalBaseUrl).toBeUndefined();

    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      ADMIN_PORTAL_BASE_URL: 'https://admin.registry.campus.internal:8443',
    }).adminPortalBaseUrl).toEqual(new URL('https://admin.registry.campus.internal:8443'));

    for (const invalidOrigin of [
      '',
      'http://admin.registry.campus.internal',
      'https://operator@admin.registry.campus.internal',
      'https://admin.registry.campus.internal/portal',
      'https://admin.registry.campus.internal?mode=admin',
      'https://admin.registry.campus.internal#portal',
      ' https://admin.registry.campus.internal',
      "https://admin\n.registry.campus.internal",
      'not-a-url',
    ]) {
      expect(() => loadConfig({
        ...environment,
        COOKIE_SECURE: 'true',
        ADMIN_PORTAL_BASE_URL: invalidOrigin,
      })).toThrow(/ADMIN_PORTAL_BASE_URL must be an exact HTTPS origin/u);
    }

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      ADMIN_PORTAL_BASE_URL: environment.PUBLIC_BASE_URL,
    })).toThrow(/ADMIN_PORTAL_BASE_URL must be distinct from PUBLIC_BASE_URL/u);

    const brokerEnvironment = withTunnelBroker(environment);
    expect(() => loadConfig({
      ...brokerEnvironment,
      COOKIE_SECURE: 'true',
      ADMIN_PORTAL_BASE_URL: brokerEnvironment.TUNNEL_BROKER_PUBLIC_ORIGIN,
    })).toThrow(/ADMIN_PORTAL_BASE_URL must be distinct from TUNNEL_BROKER_PUBLIC_ORIGIN/u);
  });

  it('requires a complete, independent signing profile when the tunnel broker is enabled', () => {
    const environment = productionEnvironment();
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_BROKER_ENABLED: 'true',
    })).toThrow(/TUNNEL_ASSERTION_PRIVATE_KEY_FILE/u);

    expect(() => loadConfig({
      ...withTunnelBroker(environment, true),
      COOKIE_SECURE: 'true',
    })).toThrow(/must be independent/u);

    const independentEnvironment = withTunnelBroker(environment);
    expect(() => loadConfig({
      ...independentEnvironment,
      COOKIE_SECURE: 'true',
      FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE: independentEnvironment.TUNNEL_ASSERTION_PRIVATE_KEY_FILE,
      FIREWALL_POLICY_SIGNING_PUBLIC_KEY_FILE: independentEnvironment.TUNNEL_ASSERTION_PUBLIC_KEY_FILE,
    })).toThrow(/Firewall policy signing key must be independent/u);

    const config = loadConfig({
      ...independentEnvironment,
      COOKIE_SECURE: 'true',
    });
    expect(config.tunnelBroker).toMatchObject({
      gatewayIds: ['gateway-rack-a-01', 'gateway-rack-b-01'],
      gatewayPools: {
        'gateway-rack-a-01': { canonical: '10.90.10.0/24', prefix: 24 },
        'gateway-rack-b-01': { canonical: '10.90.11.0/24', prefix: 24 },
      },
      gatewayProtectedNetworks: {
        'gateway-rack-a-01': { canonical: '10.80.0.0/24', prefix: 24 },
        'gateway-rack-b-01': { canonical: '10.80.0.0/24', prefix: 24 },
      },
      gatewayProtectedDnsServers: {
        'gateway-rack-a-01': '10.80.0.53',
        'gateway-rack-b-01': '10.80.0.53',
      },
      gatewayEndpoints: [
        { gatewayId: 'gateway-rack-a-01', protocol: 'ikev2', host: '10.20.50.11', port: 500 },
        { gatewayId: 'gateway-rack-b-01', protocol: 'ikev2', host: '10.20.50.12', port: 500 },
      ],
      gatewayRuntimeHeartbeatTtlSeconds: 15,
      gatewayMaximumSessions: 100,
      sourceZone: 'managed_clients',
      publicOrigin: new URL('https://broker.registry.campus.internal'),
      tunnelAssertionSigning: {
        format: 'v2',
        acceptanceMode: 'ga',
        mlDsa65KeyId: 'tunnel-assertion-ml-dsa-2026',
        acceptedMlDsa65KeyIds: ['tunnel-assertion-ml-dsa-2026', 'tunnel-assertion-ml-dsa-next-2026'],
        mlDsa65ProviderCommand: '["/usr/local/bin/st-ml-dsa65-provider"]',
      },
      trustMtlsProxyHeaders: false,
      mtlsProxyCidrs: [],
      sessionTtlSeconds: 28_800,
      heartbeatLeaseSeconds: 180,
      firewallSnapshotTtlSeconds: 300,
      devicePostureMaxAgeSeconds: 900,
    });
  });

  it('requires SignedEnvelopeV2 tunnel assertions in production GA broker configuration', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_ASSERTION_SIGNING_FORMAT: 'legacy',
    })).toThrow(/Production requires TUNNEL_ASSERTION_SIGNING_FORMAT=v2/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_ASSERTION_ACCEPTANCE_MODE: 'migration',
    })).toThrow(/Production requires TUNNEL_ASSERTION_ACCEPTANCE_MODE=ga/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_ASSERTION_ML_DSA65_KEY_ID: '',
    })).toThrow(/TUNNEL_ASSERTION_ML_DSA65_KEY_ID/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS: 'tunnel-assertion-ml-dsa-next-2026',
    })).toThrow(/must include TUNNEL_ASSERTION_ML_DSA65_KEY_ID/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON: 'not-json',
    })).toThrow(/JSON string array/u);
  });

  it('requires a distinct exact HTTPS origin for the mTLS broker', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_BROKER_PUBLIC_ORIGIN: '',
    })).toThrow(/TUNNEL_BROKER_PUBLIC_ORIGIN is required/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_BROKER_PUBLIC_ORIGIN: 'http://broker.registry.campus.internal',
    })).toThrow(/exact HTTPS origin/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_BROKER_PUBLIC_ORIGIN: 'https://registry.campus.internal',
    })).toThrow(/must be distinct/u);
  });

  it('keeps posture freshness above the fixed five-minute client interval', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_POSTURE_MAX_AGE_SECONDS: '300',
    })).toThrow(/DEVICE_POSTURE_MAX_AGE_SECONDS/u);
    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_POSTURE_MAX_AGE_SECONDS: '360',
    }).tunnelBroker?.devicePostureMaxAgeSeconds).toBe(360);
  });

  it('requires one non-overlapping, capacity-sized IP pool per approved gateway', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_POOLS: 'gateway-rack-a-01=10.90.10.0/24',
    })).toThrow(/one unique/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_POOLS: 'gateway-rack-a-01=10.90.10.0/24,gateway-rack-b-01=10.90.10.128/24',
    })).toThrow(/overlap/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_POOLS: 'gateway-rack-a-01=10.90.10.0/25,gateway-rack-b-01=10.90.11.0/25',
    })).toThrow(/\/16 through \/24/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_MAXIMUM_SESSIONS: '300',
    })).toThrow(/exceeds the allocatable client addresses/u);
  });

  it('requires one immutable physical endpoint per approved gateway', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_ENDPOINTS: 'gateway-rack-a-01=ikev2://10.20.50.11',
    })).toThrow(/one unique/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_ENDPOINTS:
        'gateway-rack-a-01=ikev2://10.20.50.11,'
        + 'gateway-rack-b-01=ikev2://10.20.50.11',
    })).toThrow(/must not assign one physical endpoint/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_ENDPOINTS:
        'gateway-rack-a-01=https://10.20.50.11:500,'
        + 'gateway-rack-b-01=ikev2://10.20.50.12',
    })).toThrow(/IP-literal/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_ENDPOINTS:
        'gateway-rack-a-01=ikev2://vpn-a.campus.internal,'
        + 'gateway-rack-b-01=ikev2://10.20.50.12',
    })).toThrow(/IP-literal/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_RUNTIME_HEARTBEAT_TTL_SECONDS: '121',
    })).toThrow(/between 5 and 120/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TUNNEL_GATEWAY_MAXIMUM_SESSIONS: '0',
    })).toThrow(/between 1 and 1000000/u);
  });

  it('accepts mTLS identity headers only behind an explicit fixed proxy boundary', () => {
    const environment = withTunnelBroker(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TRUST_PROXY: 'false',
      TUNNEL_TRUST_MTLS_PROXY_HEADERS: 'true',
    })).toThrow(/requires a fixed TRUST_PROXY boundary/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TRUST_PROXY: '127.0.0.1/32',
      TUNNEL_TRUST_MTLS_PROXY_HEADERS: 'true',
    })).toThrow(/TUNNEL_MTLS_PROXY_CIDRS/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TRUST_PROXY: '1',
      TUNNEL_TRUST_MTLS_PROXY_HEADERS: 'true',
      TUNNEL_MTLS_PROXY_CIDRS: '10.244.1.7/16',
    })).toThrow(/canonical network addresses without host bits/u);
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TRUST_PROXY: '1',
      TUNNEL_TRUST_MTLS_PROXY_HEADERS: 'true',
      TUNNEL_MTLS_PROXY_CIDRS: '2001:db8::1/64',
    })).toThrow(/canonical network addresses without host bits/u);
    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      TRUST_PROXY: '1',
      TUNNEL_TRUST_MTLS_PROXY_HEADERS: 'true',
      TUNNEL_MTLS_PROXY_CIDRS: '127.0.0.1/32,::1/128,10.244.0.0/16,2001:db8::/64',
    }).tunnelBroker).toMatchObject({
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32', '::1/128', '10.244.0.0/16', '2001:db8::/64'],
    });
  });

  it('keeps demo bootstrap controls out of production config', () => {
    const environment = productionEnvironment();
    expect(loadConfig({
      ...environment,
      NODE_ENV: 'development',
      PUBLIC_BASE_URL: 'http://localhost:3000',
      DEMO_BOOTSTRAP_ENABLED: 'true',
    }).demoBootstrapEnabled).toBe(true);

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEMO_BOOTSTRAP_ENABLED: 'true',
    })).toThrow(/DEMO_BOOTSTRAP_ENABLED is forbidden in production/u);
  });

  it('bounds the optional demo shared-NAT source behind one exact proxy hop', () => {
    const environment = productionEnvironment();
    const demoEnvironment = {
      ...environment,
      NODE_ENV: 'development',
      PUBLIC_BASE_URL: 'http://localhost:3000',
      DEMO_BOOTSTRAP_ENABLED: 'true',
      DEMO_LAN_CIDR: '192.168.50.0/24',
      TRUST_PROXY: '10.83.0.10/32',
      DEMO_SHARED_NAT_SOURCE_IP: '10.83.0.1',
    };
    expect(loadConfig(demoEnvironment)).toMatchObject({
      trustProxy: ['10.83.0.10/32'],
      demoSharedNatSourceIp: '10.83.0.1',
    });

    expect(() => loadConfig({
      ...demoEnvironment,
      DEMO_BOOTSTRAP_ENABLED: 'false',
    })).toThrow(/requires DEMO_BOOTSTRAP_ENABLED=true/u);
    expect(() => loadConfig({
      ...demoEnvironment,
      DEMO_SHARED_NAT_SOURCE_IP: '192.168.50.1',
    })).toThrow(/must be outside DEMO_LAN_CIDR/u);
    expect(() => loadConfig({
      ...demoEnvironment,
      DEMO_SHARED_NAT_SOURCE_IP: '203.0.113.1',
    })).toThrow(/private RFC1918/u);
    expect(() => loadConfig({
      ...demoEnvironment,
      TRUST_PROXY: '1',
    })).toThrow(/one exact canonical IPv4 \/32/u);
    expect(() => loadConfig({
      ...demoEnvironment,
      TRUST_PROXY: '10.83.0.1/32',
    })).toThrow(/distinct exact canonical IPv4 \/32/u);
  });

  it('requires commissioned admin device IDs when OIDC admin-device binding is enabled', () => {
    const environment = withOidcSessionBridge(productionEnvironment());
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      OIDC_SESSION_REQUIRE_ADMIN_DEVICE: 'true',
    })).toThrow(/OIDC_SESSION_ADMIN_DEVICE_IDS/u);

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      OIDC_SESSION_REQUIRE_ADMIN_DEVICE: 'true',
      OIDC_SESSION_ADMIN_DEVICE_CLAIM: 'bad claim',
      OIDC_SESSION_ADMIN_DEVICE_IDS: 'admin-laptop-01',
    })).toThrow(/OIDC_SESSION_ADMIN_DEVICE_CLAIM is invalid/u);

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      OIDC_SESSION_SECURITY_EPOCH_CLAIM: 'bad claim',
    })).toThrow(/OIDC_SESSION_SECURITY_EPOCH_CLAIM is invalid/u);

    const config = loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      OIDC_SESSION_REQUIRE_ADMIN_DEVICE: 'true',
      OIDC_SESSION_ADMIN_DEVICE_CLAIM: 'st_admin_device_id',
      OIDC_SESSION_SECURITY_EPOCH_CLAIM: 'st_auth_epoch',
      OIDC_SESSION_ADMIN_DEVICE_IDS: 'admin-laptop-01,admin-jumpbox-02',
    });
    expect(config.oidcSessionBridge?.securityEpochClaim).toBe('st_auth_epoch');
    expect(config.oidcSessionBridge?.adminDeviceBinding).toEqual({
      requiredForAdminSessions: true,
      claimName: 'st_admin_device_id',
      allowedDeviceIds: ['admin-laptop-01', 'admin-jumpbox-02'],
    });
  });

  it('validates commissioned device certificate CA material and forbids demo issuance in production', async () => {
    const environment = await withDeviceCertificateCa(productionEnvironment());
    const { publicKey: attestationPublicKey } = generateKeyPairSync('ed25519');
    const attestationPublicKeyPath = join(directories.at(-1)!, 'attestation-public.pem');
    writeFileSync(attestationPublicKeyPath, attestationPublicKey.export({ type: 'spki', format: 'pem' }));
    const config = loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_ATTESTATION_VERIFIER: 'ra-signed-verdict-v1',
      DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE: attestationPublicKeyPath,
      DEVICE_CERTIFICATE_ATTESTATION_KEY_ID: 'device-ra-2026',
    });
    expect(config.deviceCertificateAuthority).toMatchObject({
      keyId: 'device-ca-2026',
      leafValidityDays: 90,
      crlValidityHours: 24,
      allowUnattestedDemoIssuance: false,
      attestationVerifier: {
        verifier: 'ra-signed-verdict-v1',
        keyId: 'device-ra-2026',
        maxStatementAgeSeconds: 600,
        maxClockSkewSeconds: 60,
      },
    });

    expect(loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_ATTESTATION_VERIFIER: 'ra-signed-verdict-v1',
      DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE: attestationPublicKeyPath,
      DEVICE_CERTIFICATE_ATTESTATION_KEY_ID: 'r1',
    }).deviceCertificateAuthority?.attestationVerifier?.keyId).toBe('r1');
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_ATTESTATION_VERIFIER: 'ra-signed-verdict-v1',
      DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE: attestationPublicKeyPath,
      DEVICE_CERTIFICATE_ATTESTATION_KEY_ID: `r${'a'.repeat(100)}`,
    })).toThrow(/DEVICE_CERTIFICATE_ATTESTATION_KEY_ID is invalid/u);

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_ATTESTATION_VERIFIER: 'ra-signed-verdict-v1',
    })).toThrow(/DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE/u);

    const { publicKey: rsaPublicKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
    const invalidAttestationPublicKeyPath = join(directories.at(-1)!, 'attestation-rsa-public.pem');
    writeFileSync(invalidAttestationPublicKeyPath, rsaPublicKey.export({ type: 'spki', format: 'pem' }));
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_ATTESTATION_VERIFIER: 'ra-signed-verdict-v1',
      DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE: invalidAttestationPublicKeyPath,
      DEVICE_CERTIFICATE_ATTESTATION_KEY_ID: 'device-ra-2026',
    })).toThrow(/Ed25519 public key/u);

    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE: 'true',
    })).toThrow(/forbidden in production/u);

    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const mismatchedKey = join(directories.at(-1)!, 'mismatched-device-ca-key.pem');
    writeFileSync(mismatchedKey, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    expect(() => loadConfig({
      ...environment,
      COOKIE_SECURE: 'true',
      DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE: mismatchedKey,
    })).toThrow(/does not match/u);
  });
});
