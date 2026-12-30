export type NodeDeliveryDispositionAction = "retry" | "supersede";

export interface NodeDeliveryDispositionFormState {
  action: NodeDeliveryDispositionAction;
  reason: string;
}

export interface NodeDeliveryDispositionPayload {
  action: NodeDeliveryDispositionAction;
  reason: string;
}

export function nodeDeliveryDispositionFormToPayload(
  form: NodeDeliveryDispositionFormState,
): { payload: NodeDeliveryDispositionPayload } | { error: string } {
  const reason = form.reason.trim();
  if (form.action !== "retry" && form.action !== "supersede") {
    return { error: "Choose retry or supersede" };
  }
  if (reason.length < 10) {
    return { error: "Reason must be at least 10 characters" };
  }
  if (reason.length > 512) {
    return { error: "Reason must be at most 512 characters" };
  }
  return { payload: { action: form.action, reason } };
}
