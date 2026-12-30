import { readFile } from "node:fs/promises";
import https from "node:https";

export async function loadControlTls({
  caPath = process.env.HEXSHIELD_CP3_ROOT_CA,
  certificatePath = process.env.HEXSHIELD_CP3_CONTROL_CERT ?? "/tmp/hexshield-cp3-control-client.crt",
  keyPath = process.env.HEXSHIELD_CP3_CONTROL_KEY ?? "/tmp/hexshield-cp3-control-client.key",
} = {}) {
  if (!caPath) {
    throw new Error("HEXSHIELD_CP3_ROOT_CA is required");
  }
  try {
    const [ca, cert, key] = await Promise.all([
      readFile(caPath),
      readFile(certificatePath),
      readFile(keyPath),
    ]);
    return { ca, cert, key };
  } catch (error) {
    throw new Error(
      "CP3 controller TLS files are required; run the aggregate harness or set HEXSHIELD_CP3_CONTROL_CERT and HEXSHIELD_CP3_CONTROL_KEY",
      { cause: error },
    );
  }
}

export function controlJson({
  port,
  path,
  method = "GET",
  body,
  servername,
  tls,
  includeClientCertificate = true,
  timeout = 3000,
}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const request = https.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      servername,
      ca: tls.ca,
      ...(includeClientCertificate ? { cert: tls.cert, key: tls.key } : {}),
      headers: payload ? {
        "content-type": "application/json",
        "content-length": payload.length,
      } : { "content-length": 0 },
      timeout,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({
        statusCode: response.statusCode,
        body: text ? JSON.parse(text) : {},
      });
    });
    request.on("timeout", () => {
      request.destroy(new Error("control-plane request timeout"));
    });
    request.on("error", reject);
    request.end(payload);
  });
}
