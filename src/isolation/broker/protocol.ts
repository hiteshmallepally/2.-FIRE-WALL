export const BROKER_PROTOCOL_VERSION = 1 as const;

export const BROKER_LIMITS = Object.freeze({
  maxRequestBytes: 1024 * 1024,
  maxInputBytes: 256 * 1024,
  maxOutputBytes: 1024 * 1024,
  maxToolIdLength: 128,
  maxRequestIdLength: 128,
  maxTimeoutMs: 120_000,
  maxMemoryLimitMb: 4096,
  maxCpuLimit: 4,
  maxPidsLimit: 256,
});

export interface BrokerExecutionRequest {
  version: typeof BROKER_PROTOCOL_VERSION;
  requestId: string;
  toolId: string;
  input: Record<string, unknown>;
}

export interface BrokerExecutionResponse {
  version: typeof BROKER_PROTOCOL_VERSION;
  requestId: string;
  success: boolean;
  result?: {
    stdout: string;
    stderr: string;
    exitCode: number;
  };
  error?: {
    code: string;
    message: string;
  };
}

export class BrokerProtocolError extends Error {
  public readonly code:
    | 'INVALID_REQUEST'
    | 'INVALID_RESPONSE'
    | 'UNSUPPORTED_VERSION'
    | 'REQUEST_TOO_LARGE'
    | 'INPUT_TOO_LARGE';

  constructor(
    message: string,
    code:
      | 'INVALID_REQUEST'
      | 'INVALID_RESPONSE'
      | 'UNSUPPORTED_VERSION'
      | 'REQUEST_TOO_LARGE'
      | 'INPUT_TOO_LARGE'
  ) {
    super(message);

    this.name = 'BrokerProtocolError';
    this.code = code;
  }
}

function isPlainObject(
  value: unknown
): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') {
    return false;
  }

  const prototype = Object.getPrototypeOf(value);

  return (
    prototype === Object.prototype ||
    prototype === null
  );
}

function hasExactKeys(
  value: Record<string, unknown>,
  allowedKeys: readonly string[]
): boolean {
  return Object.keys(value).every((key) =>
    allowedKeys.includes(key)
  );
}

function isValidIdentifier(
  value: unknown,
  maxLength: number
): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maxLength &&
    /^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/.test(value)
  );
}

export function validateBrokerExecutionRequest(
  value: unknown
): BrokerExecutionRequest {
  if (!isPlainObject(value)) {
    throw new BrokerProtocolError(
      'Request must be a JSON object',
      'INVALID_REQUEST'
    );
  }

  if (
    !hasExactKeys(value, [
      'version',
      'requestId',
      'toolId',
      'input',
    ])
  ) {
    throw new BrokerProtocolError(
      'Request contains unknown fields',
      'INVALID_REQUEST'
    );
  }

  if (value.version !== BROKER_PROTOCOL_VERSION) {
    throw new BrokerProtocolError(
      'Unsupported broker protocol version',
      'UNSUPPORTED_VERSION'
    );
  }

  if (
    !isValidIdentifier(
      value.requestId,
      BROKER_LIMITS.maxRequestIdLength
    )
  ) {
    throw new BrokerProtocolError(
      'Invalid request ID',
      'INVALID_REQUEST'
    );
  }

  if (
    !isValidIdentifier(
      value.toolId,
      BROKER_LIMITS.maxToolIdLength
    )
  ) {
    throw new BrokerProtocolError(
      'Invalid tool ID',
      'INVALID_REQUEST'
    );
  }

  if (!isPlainObject(value.input)) {
    throw new BrokerProtocolError(
      'Tool input must be a JSON object',
      'INVALID_REQUEST'
    );
  }

  let inputBytes: number;

  try {
    inputBytes = Buffer.byteLength(
      JSON.stringify(value.input),
      'utf8'
    );
  } catch {
    throw new BrokerProtocolError(
      'Tool input cannot be serialized',
      'INVALID_REQUEST'
    );
  }

  if (inputBytes > BROKER_LIMITS.maxInputBytes) {
    throw new BrokerProtocolError(
      'Tool input exceeds broker limit',
      'INPUT_TOO_LARGE'
    );
  }

  return value as unknown as BrokerExecutionRequest;
}

export function validateBrokerRequestBytes(
  byteLength: number
): void {
  if (
    !Number.isSafeInteger(byteLength) ||
    byteLength < 0
  ) {
    throw new BrokerProtocolError(
      'Invalid request byte length',
      'INVALID_REQUEST'
    );
  }

  if (byteLength > BROKER_LIMITS.maxRequestBytes) {
    throw new BrokerProtocolError(
      'Broker request exceeds maximum size',
      'REQUEST_TOO_LARGE'
    );
  }
}

export function validateBrokerExecutionResponse(
  value: unknown,
  expectedRequestId: string
): BrokerExecutionResponse {
  if (!isPlainObject(value)) {
    throw new BrokerProtocolError(
      'Response must be a JSON object',
      'INVALID_RESPONSE'
    );
  }

  if (
    !hasExactKeys(value, [
      'version',
      'requestId',
      'success',
      'result',
      'error',
    ])
  ) {
    throw new BrokerProtocolError(
      'Response contains unknown fields',
      'INVALID_RESPONSE'
    );
  }

  if (value.version !== BROKER_PROTOCOL_VERSION) {
    throw new BrokerProtocolError(
      'Unsupported broker response version',
      'UNSUPPORTED_VERSION'
    );
  }

  if (
    value.requestId !== expectedRequestId ||
    typeof value.requestId !== 'string'
  ) {
    throw new BrokerProtocolError(
      'Broker response request ID mismatch',
      'INVALID_RESPONSE'
    );
  }

  if (typeof value.success !== 'boolean') {
    throw new BrokerProtocolError(
      'Invalid broker response status',
      'INVALID_RESPONSE'
    );
  }

  if (value.success) {
    if (
      !isPlainObject(value.result) ||
      value.error !== undefined
    ) {
      throw new BrokerProtocolError(
        'Successful response must contain only a result',
        'INVALID_RESPONSE'
      );
    }

    if (
      !hasExactKeys(value.result, [
        'stdout',
        'stderr',
        'exitCode',
      ]) ||
      typeof value.result.stdout !== 'string' ||
      typeof value.result.stderr !== 'string' ||
      !Number.isSafeInteger(value.result.exitCode) ||
      (value.result.exitCode as number) < 0
    ) {
      throw new BrokerProtocolError(
        'Invalid execution result',
        'INVALID_RESPONSE'
      );
    }

    const outputBytes =
      Buffer.byteLength(value.result.stdout, 'utf8') +
      Buffer.byteLength(value.result.stderr, 'utf8');

    if (outputBytes > BROKER_LIMITS.maxOutputBytes) {
      throw new BrokerProtocolError(
        'Broker response output exceeds maximum size',
        'INVALID_RESPONSE'
      );
    }
  } else {
    if (
      !isPlainObject(value.error) ||
      value.result !== undefined ||
      !hasExactKeys(value.error, ['code', 'message']) ||
      typeof value.error.code !== 'string' ||
      value.error.code.length === 0 ||
      value.error.code.length > 64 ||
      typeof value.error.message !== 'string' ||
      value.error.message.length === 0 ||
      value.error.message.length > 512
    ) {
      throw new BrokerProtocolError(
        'Invalid broker error response',
        'INVALID_RESPONSE'
      );
    }
  }

  return value as unknown as BrokerExecutionResponse;
}
