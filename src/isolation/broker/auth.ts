
import crypto from 'node:crypto';

export interface BrokerAuthHeaders {
  timestamp: string;
  nonce: string;
  signature: string;
}

export interface BrokerAuthRequest {
  method: string;
  path: string;
  body: string | Uint8Array;
  headers: BrokerAuthHeaders;
}

export interface NonceReplayStore {
  /**
   * Atomically records a nonce if it has not already been consumed.
   * Returns false if the nonce was previously consumed.
   */
  consume(
    nonce: string,
    expiresAtMs: number,
    nowMs: number
  ): Promise<boolean>;
}

export interface BrokerAuthOptions {
  maxClockSkewMs?: number;
  nowMs?: number;
}

export class BrokerAuthError extends Error {
  public readonly code:
    | 'INVALID_SECRET'
    | 'INVALID_REQUEST'
    | 'INVALID_HEADERS'
    | 'INVALID_TIMESTAMP'
    | 'INVALID_NONCE'
    | 'INVALID_SIGNATURE'
    | 'REPLAYED_REQUEST';

  constructor(
    message: string,
    code:
      | 'INVALID_SECRET'
      | 'INVALID_REQUEST'
      | 'INVALID_HEADERS'
      | 'INVALID_TIMESTAMP'
      | 'INVALID_NONCE'
      | 'INVALID_SIGNATURE'
      | 'REPLAYED_REQUEST'
  ) {
    super(message);

    this.name = 'BrokerAuthError';
    this.code = code;
  }
}

const DEFAULT_MAX_CLOCK_SKEW_MS = 30_000;
const MIN_SECRET_BYTES = 32;

function getSecretBuffer(secret: string): Buffer {
  if (
    typeof secret !== 'string' ||
    Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES
  ) {
    throw new BrokerAuthError(
      'Broker authentication secret must contain at least 32 bytes',
      'INVALID_SECRET'
    );
  }

  return Buffer.from(secret, 'utf8');
}

function getBodyBuffer(body: string | Uint8Array): Buffer {
  if (typeof body === 'string') {
    return Buffer.from(body, 'utf8');
  }

  if (body instanceof Uint8Array) {
    return Buffer.from(body);
  }

  throw new BrokerAuthError(
    'Invalid broker request body',
    'INVALID_REQUEST'
  );
}

function validateMethodAndPath(
  method: string,
  path: string
): void {
  if (
    typeof method !== 'string' ||
    !/^[A-Za-z]+$/.test(method) ||
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    /[\r\n]/.test(path)
  ) {
    throw new BrokerAuthError(
      'Invalid HTTP method or request path',
      'INVALID_REQUEST'
    );
  }
}

function createCanonicalMessage(
  method: string,
  path: string,
  timestamp: string,
  nonce: string,
  body: Buffer
): string {
  validateMethodAndPath(method, path);

  const bodyHash = crypto
    .createHash('sha256')
    .update(body)
    .digest('hex');

  return [
    'v1',
    method.toUpperCase(),
    path,
    timestamp,
    nonce,
    bodyHash,
  ].join('\n');
}

export function createBrokerSignature(
  secret: string,
  method: string,
  path: string,
  timestamp: string,
  nonce: string,
  body: string | Uint8Array
): string {
  const secretBuffer = getSecretBuffer(secret);
  const bodyBuffer = getBodyBuffer(body);

  const canonicalMessage = createCanonicalMessage(
    method,
    path,
    timestamp,
    nonce,
    bodyBuffer
  );

  return crypto
    .createHmac('sha256', secretBuffer)
    .update(canonicalMessage, 'utf8')
    .digest('hex');
}

export interface BrokerResponseAuthContext {
  timestamp: string;
  nonce: string;
}

function createResponseCanonicalMessage(
  method: string,
  path: string,
  statusCode: number,
  requestAuth: BrokerResponseAuthContext,
  body: Buffer
): string {
  validateMethodAndPath(method, path);

  if (
    !Number.isInteger(statusCode) ||
    statusCode < 100 ||
    statusCode > 599
  ) {
    throw new BrokerAuthError(
      'Invalid broker response status code',
      'INVALID_REQUEST'
    );
  }

  if (
    !requestAuth ||
    typeof requestAuth.timestamp !== 'string' ||
    !/^[0-9]{1,16}$/.test(requestAuth.timestamp)
  ) {
    throw new BrokerAuthError(
      'Invalid response authentication timestamp',
      'INVALID_TIMESTAMP'
    );
  }

  if (
    typeof requestAuth.nonce !== 'string' ||
    !/^[a-f0-9]{32}$/.test(requestAuth.nonce)
  ) {
    throw new BrokerAuthError(
      'Invalid response authentication nonce',
      'INVALID_NONCE'
    );
  }

  const bodyHash = crypto
    .createHash('sha256')
    .update(body)
    .digest('hex');

  return [
    'v1-response',
    method.toUpperCase(),
    path,
    String(statusCode),
    requestAuth.timestamp,
    requestAuth.nonce,
    bodyHash,
  ].join('\n');
}

export function signBrokerResponse(
  secret: string,
  method: string,
  path: string,
  statusCode: number,
  requestAuth: BrokerResponseAuthContext,
  body: string | Uint8Array
): string {
  const secretBuffer = getSecretBuffer(secret);
  const bodyBuffer = getBodyBuffer(body);

  const canonicalMessage = createResponseCanonicalMessage(
    method,
    path,
    statusCode,
    requestAuth,
    bodyBuffer
  );

  return crypto
    .createHmac('sha256', secretBuffer)
    .update(canonicalMessage, 'utf8')
    .digest('hex');
}

export function verifyBrokerResponse(
  secret: string,
  method: string,
  path: string,
  statusCode: number,
  requestAuth: BrokerResponseAuthContext,
  body: string | Uint8Array,
  signature: string
): void {
  const secretBuffer = getSecretBuffer(secret);

  if (
    typeof signature !== 'string' ||
    !/^[a-f0-9]{64}$/.test(signature)
  ) {
    throw new BrokerAuthError(
      'Invalid broker response signature format',
      'INVALID_SIGNATURE'
    );
  }

  const bodyBuffer = getBodyBuffer(body);

  const canonicalMessage = createResponseCanonicalMessage(
    method,
    path,
    statusCode,
    requestAuth,
    bodyBuffer
  );

  const expectedSignature = crypto
    .createHmac('sha256', secretBuffer)
    .update(canonicalMessage, 'utf8')
    .digest();

  const suppliedSignature = Buffer.from(signature, 'hex');

  if (
    expectedSignature.length !== suppliedSignature.length ||
    !crypto.timingSafeEqual(
      expectedSignature,
      suppliedSignature
    )
  ) {
    throw new BrokerAuthError(
      'Broker response signature verification failed',
      'INVALID_SIGNATURE'
    );
  }
}

export function signBrokerRequest(
  secret: string,
  method: string,
  path: string,
  body: string | Uint8Array,
  timestampMs: number = Date.now(),
  nonce: string = crypto.randomBytes(16).toString('hex')
): BrokerAuthHeaders {
  if (
    !Number.isSafeInteger(timestampMs) ||
    timestampMs <= 0
  ) {
    throw new BrokerAuthError(
      'Invalid signing timestamp',
      'INVALID_TIMESTAMP'
    );
  }

  if (!/^[a-f0-9]{32}$/.test(nonce)) {
    throw new BrokerAuthError(
      'Invalid signing nonce',
      'INVALID_NONCE'
    );
  }

  const timestamp = String(timestampMs);

  const signature = createBrokerSignature(
    secret,
    method,
    path,
    timestamp,
    nonce,
    body
  );

  return {
    timestamp,
    nonce,
    signature,
  };
}

export class InMemoryNonceReplayStore
  implements NonceReplayStore
{
  private readonly consumed = new Map<string, number>();

  async consume(
    nonce: string,
    expiresAtMs: number,
    nowMs: number
  ): Promise<boolean> {
    // Remove expired entries before checking the new nonce.
    for (const [storedNonce, expiry] of this.consumed) {
      if (expiry <= nowMs) {
        this.consumed.delete(storedNonce);
      }
    }

    const existingExpiry = this.consumed.get(nonce);

    if (
      existingExpiry !== undefined &&
      existingExpiry > nowMs
    ) {
      return false;
    }

    this.consumed.set(nonce, expiresAtMs);

    return true;
  }
}

export async function verifyBrokerRequest(
  secret: string,
  request: BrokerAuthRequest,
  replayStore: NonceReplayStore,
  options: BrokerAuthOptions = {}
): Promise<void> {
  const secretBuffer = getSecretBuffer(secret);

  if (
    !request ||
    typeof request !== 'object' ||
    !request.headers ||
    typeof request.headers !== 'object'
  ) {
    throw new BrokerAuthError(
      'Missing broker authentication headers',
      'INVALID_HEADERS'
    );
  }

  const { timestamp, nonce, signature } = request.headers;

  if (
    typeof timestamp !== 'string' ||
    typeof nonce !== 'string' ||
    typeof signature !== 'string'
  ) {
    throw new BrokerAuthError(
      'Malformed broker authentication headers',
      'INVALID_HEADERS'
    );
  }

  if (!/^[0-9]{1,16}$/.test(timestamp)) {
    throw new BrokerAuthError(
      'Invalid broker timestamp format',
      'INVALID_TIMESTAMP'
    );
  }

  const timestampMs = Number(timestamp);

  if (
    !Number.isSafeInteger(timestampMs) ||
    timestampMs <= 0
  ) {
    throw new BrokerAuthError(
      'Invalid broker timestamp',
      'INVALID_TIMESTAMP'
    );
  }

  if (!/^[a-f0-9]{32}$/.test(nonce)) {
    throw new BrokerAuthError(
      'Invalid broker nonce',
      'INVALID_NONCE'
    );
  }

  if (!/^[a-f0-9]{64}$/.test(signature)) {
    throw new BrokerAuthError(
      'Invalid broker signature format',
      'INVALID_SIGNATURE'
    );
  }

  const maxClockSkewMs =
    options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;

  const nowMs = options.nowMs ?? Date.now();

  if (
    !Number.isSafeInteger(maxClockSkewMs) ||
    maxClockSkewMs < 0 ||
    !Number.isSafeInteger(nowMs) ||
    nowMs <= 0
  ) {
    throw new BrokerAuthError(
      'Invalid broker authentication configuration',
      'INVALID_REQUEST'
    );
  }

  if (Math.abs(nowMs - timestampMs) > maxClockSkewMs) {
    throw new BrokerAuthError(
      'Broker request timestamp is outside the allowed window',
      'INVALID_TIMESTAMP'
    );
  }

  const bodyBuffer = getBodyBuffer(request.body);

  const canonicalMessage = createCanonicalMessage(
    request.method,
    request.path,
    timestamp,
    nonce,
    bodyBuffer
  );

  const expectedSignature = crypto
    .createHmac('sha256', secretBuffer)
    .update(canonicalMessage, 'utf8')
    .digest();

  const suppliedSignature = Buffer.from(signature, 'hex');

  if (
    expectedSignature.length !== suppliedSignature.length ||
    !crypto.timingSafeEqual(
      expectedSignature,
      suppliedSignature
    )
  ) {
    throw new BrokerAuthError(
      'Broker request signature verification failed',
      'INVALID_SIGNATURE'
    );
  }

  // Keep the nonce through the inclusive end of the
  // accepted timestamp window.
  const expiresAtMs =
    timestampMs + maxClockSkewMs + 1;

  if (!Number.isSafeInteger(expiresAtMs)) {
    throw new BrokerAuthError(
      'Invalid broker nonce expiration',
      'INVALID_TIMESTAMP'
    );
  }

  // Consume only after the signature and timestamp are valid.
  // A production implementation must provide an atomic shared store.
  const accepted = await replayStore.consume(
    nonce,
    expiresAtMs,
    nowMs
  );

  if (!accepted) {
    throw new BrokerAuthError(
      'Broker request nonce has already been used',
      'REPLAYED_REQUEST'
    );
  }
}
