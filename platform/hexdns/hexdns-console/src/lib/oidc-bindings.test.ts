import { describe, expect, test } from "bun:test";
import { oidcBindingFormToPayload } from "./oidc-bindings";

describe("oidcBindingFormToPayload", () => {
  test("trims subject and binds to the selected user", () => {
    expect(oidcBindingFormToPayload({ subject: " subject-123 ", userId: " user-1 " })).toEqual({
      payload: { subject: "subject-123", userId: "user-1" },
    });
  });

  test("rejects missing or control-bearing subjects", () => {
    expect(oidcBindingFormToPayload({ subject: " ", userId: "user-1" })).toHaveProperty("error");
    expect(oidcBindingFormToPayload({ subject: "subject\n1", userId: "user-1" })).toHaveProperty(
      "error",
    );
  });

  test("requires a bounded current-user id", () => {
    expect(oidcBindingFormToPayload({ subject: "subject-1", userId: "" })).toHaveProperty("error");
    expect(
      oidcBindingFormToPayload({ subject: "subject-1", userId: "u".repeat(129) }),
    ).toHaveProperty("error");
  });
});
