export class GatewayAgentError extends Error {
  constructor(code, message, options = undefined) {
    super(message, options);
    this.name = 'GatewayAgentError';
    this.code = code;
  }
}

export class BrokerError extends GatewayAgentError {
  constructor(code, message, { status = null, rejected = false, cause = undefined } = {}) {
    super(code, message, cause === undefined ? undefined : { cause });
    this.name = 'BrokerError';
    this.status = status;
    this.rejected = rejected;
  }
}
