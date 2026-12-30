import http from "node:http";
import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_GATEWAY_CLIENT_IDENTITY,
  GATEWAY_POLICY_AUTHORIZED_HEADER,
  createServer,
  isGatewayPolicyAuthorized,
} from "../services/test-backend/server.js";

test("test backend does not trust spoofed policy authorization over direct HTTP", async () => {
  const server = createServer();
  await listen(server);

  try {
    const response = await requestJson(server.address().port, {
      [GATEWAY_POLICY_AUTHORIZED_HEADER]: "true",
    });

    assert.equal(response.statusCode, 200);
    assert.equal(response.body.service, "hexshield-test-backend");
    assert.equal(response.body.client_authorized, false);
    assert.equal(response.body.policy_authorized, false);
  } finally {
    await close(server);
  }
});

test("test backend accepts policy authorization only from the authenticated gateway identity", () => {
  assert.equal(isGatewayPolicyAuthorized(fakeRequest({
    header: "true",
    authorized: true,
    subjectaltname: `DNS:${DEFAULT_GATEWAY_CLIENT_IDENTITY}`,
    cn: "wrong-cn.hexshield.test",
  })), true);

  assert.equal(isGatewayPolicyAuthorized(fakeRequest({
    header: "true",
    authorized: true,
    subjectaltname: "DNS:other-gateway.hexshield.test",
    cn: DEFAULT_GATEWAY_CLIENT_IDENTITY,
  })), false);

  assert.equal(isGatewayPolicyAuthorized(fakeRequest({
    header: "true",
    authorized: false,
    subjectaltname: `DNS:${DEFAULT_GATEWAY_CLIENT_IDENTITY}`,
    cn: DEFAULT_GATEWAY_CLIENT_IDENTITY,
  })), false);

  assert.equal(isGatewayPolicyAuthorized(fakeRequest({
    header: undefined,
    authorized: true,
    subjectaltname: `DNS:${DEFAULT_GATEWAY_CLIENT_IDENTITY}`,
    cn: DEFAULT_GATEWAY_CLIENT_IDENTITY,
  })), false);
});

function fakeRequest({ header, authorized, subjectaltname, cn }) {
  return {
    headers: {
      ...(header === undefined ? {} : { [GATEWAY_POLICY_AUTHORIZED_HEADER]: header }),
    },
    socket: {
      authorized,
      getPeerCertificate: () => ({
        subjectaltname,
        subject: { CN: cn },
      }),
    },
  };
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

function requestJson(port, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: "127.0.0.1",
      port,
      path: "/probe",
      method: "GET",
      headers,
    }, (response) => {
      let data = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => {
        data += chunk;
      });
      response.on("end", () => {
        try {
          resolve({
            statusCode: response.statusCode,
            body: data ? JSON.parse(data) : null,
          });
        } catch (error) {
          reject(error);
        }
      });
    });
    request.once("error", reject);
    request.end();
  });
}
