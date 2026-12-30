import { expect, test } from "bun:test";

import { renderErrorPage } from "./error-page";

const nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

test("catastrophic SSR page applies the response nonce without inline script handlers", () => {
  const body = renderErrorPage(nonce);

  expect(body).toContain(`<style nonce="${nonce}">`);
  expect(body).not.toMatch(/\son[a-z]+\s*=/i);
  expect(body).not.toContain("javascript:");
  expect(body).toContain('<a class="primary" href="">Try again</a>');
});

test("catastrophic SSR page rejects malformed nonces", () => {
  expect(() => renderErrorPage("bad' nonce")).toThrow("CSP nonce");
});
