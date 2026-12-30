import { describe, expect, test } from "bun:test";
import { mfaChecklistStatus } from "./compliance-checklist";

describe("mfaChecklistStatus", () => {
  test("does not mark MFA as ready until enrollment is complete", () => {
    expect(
      mfaChecklistStatus({
        enabled: true,
        requiredForAdmins: true,
        status: "enrollment_required",
        warning: "MFA is enabled, but no active TOTP credentials are enrolled yet.",
      }),
    ).toBe("warn");
  });

  test("requires both admin enforcement and a configured runtime status", () => {
    expect(mfaChecklistStatus({ requiredForAdmins: true, status: "configured" })).toBe("ok");
    expect(mfaChecklistStatus({ requiredForAdmins: false, status: "configured" })).toBe("warn");
    expect(mfaChecklistStatus({ requiredForAdmins: true, status: "runtime-certified" })).toBe(
      "warn",
    );
  });
});
