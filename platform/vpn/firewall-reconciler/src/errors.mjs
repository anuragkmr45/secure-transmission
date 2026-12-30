export class FirewallReconcilerError extends Error {
  constructor(code, message, options = undefined) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

export class ValidationError extends FirewallReconcilerError {
  constructor(message, options = undefined) {
    super("VALIDATION_ERROR", message, options);
  }
}

export class SignatureError extends FirewallReconcilerError {
  constructor(message, options = undefined) {
    super("SIGNATURE_ERROR", message, options);
  }
}

export class ReplayError extends FirewallReconcilerError {
  constructor(message, options = undefined) {
    super("REPLAY_ERROR", message, options);
  }
}

export class StateError extends FirewallReconcilerError {
  constructor(message, options = undefined) {
    super("STATE_ERROR", message, options);
  }
}

export class CommandError extends FirewallReconcilerError {
  constructor(message, result, options = undefined) {
    super("COMMAND_ERROR", message, options);
    this.result = result;
  }
}

export class ReconciliationError extends FirewallReconcilerError {
  constructor(message, options = undefined) {
    super("RECONCILIATION_ERROR", message, options);
  }
}
