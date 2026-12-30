import { describe, expect, test } from "bun:test";
import { mapMFACredentials, mfaEnrollmentState } from "./mfa-workflow";

describe("MFA workflow mapping", () => {
  test("keeps TOTP enrollment pending until Manager reports an active credential", () => {
    const pending = mapMFACredentials({
      credentials: [
        {
          id: "mfa-pending",
          user_id: "user-1",
          method: "totp",
          display_name: "primary",
          status: "pending",
          created_at: "2026-08-01T00:00:00Z",
        },
      ],
    });

    expect(mfaEnrollmentState(pending)).toBe("pending");
    expect(
      mfaEnrollmentState([
        ...pending,
        {
          id: "mfa-active",
          userId: "user-1",
          method: "totp",
          displayName: "primary",
          status: "active",
          createdAt: "2026-08-01T00:01:00Z",
        },
      ]),
    ).toBe("active");
  });

  test("drops malformed and non-TOTP credentials from the operator workflow", () => {
    expect(
      mapMFACredentials([
        { id: "", method: "totp", status: "active" },
        { id: "webauthn-1", method: "webauthn", status: "active" },
        { id: "totp-1", method: "totp", status: "active", displayName: "phone" },
      ]),
    ).toEqual([
      {
        id: "totp-1",
        userId: "",
        method: "totp",
        displayName: "phone",
        status: "active",
        createdAt: "",
      },
    ]);
  });
});
