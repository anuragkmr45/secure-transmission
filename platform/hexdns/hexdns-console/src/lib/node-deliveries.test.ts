import { describe, expect, test } from "bun:test";
import { nodeDeliveryDispositionFormToPayload } from "./node-deliveries";

describe("node delivery disposition helpers", () => {
  test("trims and preserves a valid retry reason", () => {
    expect(
      nodeDeliveryDispositionFormToPayload({
        action: "retry",
        reason: "  operator confirmed safe retry  ",
      }),
    ).toEqual({
      payload: { action: "retry", reason: "operator confirmed safe retry" },
    });
  });

  test("accepts supersede with an explicit operator reason", () => {
    expect(
      nodeDeliveryDispositionFormToPayload({
        action: "supersede",
        reason: "newer desired state replaces this dead letter",
      }),
    ).toEqual({
      payload: {
        action: "supersede",
        reason: "newer desired state replaces this dead letter",
      },
    });
  });

  test("requires a bounded human-readable reason", () => {
    expect(nodeDeliveryDispositionFormToPayload({ action: "retry", reason: "too short" })).toEqual({
      error: "Reason must be at least 10 characters",
    });
    expect(
      nodeDeliveryDispositionFormToPayload({
        action: "retry",
        reason: "x".repeat(513),
      }),
    ).toEqual({ error: "Reason must be at most 512 characters" });
  });
});
