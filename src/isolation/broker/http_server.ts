
import http from 'node:http';
import { TextDecoder } from 'node:util';

import {
  BrokerAuthError,
  signBrokerResponse,
  verifyBrokerRequest,
} from './auth.ts';

import type {
  BrokerResponseAuthContext,
  NonceReplayStore,
} from './auth.ts';

import {
  BROKER_LIMITS,
  BrokerProtocolError,
  validateBrokerExecutionRequest,
  validateBrokerExecutionResponse,
  validateBrokerRequestBytes,
} from './protocol.ts';

import {
  BrokerExecutionService,
} from './execution_service.ts';

const EXECUTION_PATH = '/execute';

const MAX_BODY_BYTES = BROKER_LIMITS.maxRequestBytes;

const DEFAULT_BODY_TIMEOUT_MS = 30_000;
const MIN_BODY_TIMEOUT_MS = 100;
const MAX_BODY_TIMEOUT_MS = 120_000;

const HEADER_TIMEOUT_MS = 10_000;
const KEEP_ALIVE_TIMEOUT_MS = 5_000;

interface BrokerHttpServerOptions {
  secret: string;
  replayStore: NonceReplayStore;
  executionService: BrokerExecutionService;
  bodyTimeoutMs?: number;
}

interface ResponseAuthOptions {
  secret: string;
  method: string;
  path: string;
  requestAuth: BrokerResponseAuthContext;
}

class HttpBodyError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = 'HttpBodyError';
    this.statusCode = statusCode;
  }
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  responseAuth?: ResponseAuthOptions
): void {
  if (res.headersSent || res.destroyed) {
    return;
  }

  const serialized = JSON.stringify(body);
  const bytes = Buffer.from(serialized, 'utf8');

  const headers: http.OutgoingHttpHeaders = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': bytes.length,
    connection: 'close',
  };

  if (responseAuth) {
    headers['x-broker-response-signature'] =
      signBrokerResponse(
        responseAuth.secret,
        responseAuth.method,
        responseAuth.path,
        statusCode,
        responseAuth.requestAuth,
        bytes
      );
  }

  res.writeHead(statusCode, headers);
  res.shouldKeepAlive = false;
  res.end(bytes);
}

function closeRequestAfterResponse(
  req: http.IncomingMessage,
  res: http.ServerResponse
): void {
  const socket = req.socket;

  res.shouldKeepAlive = false;

  if (!req.complete) {
    req.pause();
  }

  res.once('finish', () => {
    if (!socket.destroyed) {
      socket.destroy();
    }
  });
}

function rejectRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  statusCode: number,
  error: string,
  message: string,
  responseAuth?: ResponseAuthOptions
): void {
  closeRequestAfterResponse(req, res);

  sendJson(
    res,
    statusCode,
    {
      success: false,
      error,
      message,
    },
    responseAuth
  );
}

function hasDuplicateHeaders(
  req: http.IncomingMessage
): boolean {
  const protectedHeaders = new Set([
    'content-type',
    'content-length',
    'transfer-encoding',
    'x-broker-timestamp',
    'x-broker-nonce',
    'x-broker-signature',
  ]);

  const seen = new Set<string>();

  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i].toLowerCase();

    if (!protectedHeaders.has(name)) {
      continue;
    }

    if (seen.has(name)) {
      return true;
    }

    seen.add(name);
  }

  return false;
}

function getBodyTimeout(
  value: number | undefined
): number {
  const timeout = value ?? DEFAULT_BODY_TIMEOUT_MS;

  if (
    !Number.isSafeInteger(timeout) ||
    timeout < MIN_BODY_TIMEOUT_MS ||
    timeout > MAX_BODY_TIMEOUT_MS
  ) {
    throw new Error('Invalid broker body timeout configuration');
  }

  return timeout;
}

function readRawBody(
  req: http.IncomingMessage,
  timeoutMs: number
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);

      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onError);
      req.removeListener('close', onClose);
    };

    const finish = (
      error?: Error,
      result?: Buffer
    ) => {
      if (settled) {
        return;
      }

      settled = true;
      cleanup();

      if (error) {
        reject(error);
      } else {
        resolve(result ?? Buffer.alloc(0));
      }
    };

    const timer = setTimeout(() => {
      finish(
        new HttpBodyError(
          'Request body timed out',
          408
        )
      );
    }, timeoutMs);

    const onData = (chunk: Buffer | string) => {
      const buffer = Buffer.isBuffer(chunk)
        ? chunk
        : Buffer.from(chunk);

      totalBytes += buffer.length;

      if (totalBytes > MAX_BODY_BYTES) {
        finish(
          new HttpBodyError(
            'Request body exceeds maximum size',
            413
          )
        );

        return;
      }

      chunks.push(buffer);
    };

    const onEnd = () => {
      try {
        validateBrokerRequestBytes(totalBytes);

        finish(
          undefined,
          Buffer.concat(chunks, totalBytes)
        );
      } catch {
        finish(
          new HttpBodyError(
            'Request body exceeds maximum size',
            413
          )
        );
      }
    };

    const onAborted = () => {
      finish(
        new HttpBodyError(
          'Request body was aborted',
          400
        )
      );
    };

    const onError = () => {
      finish(
        new HttpBodyError(
          'Request body could not be read',
          400
        )
      );
    };

    const onClose = () => {
      if (!req.complete) {
        finish(
          new HttpBodyError(
            'Request body connection closed',
            400
          )
        );
      }
    };

    req.on('data', onData);
    req.once('end', onEnd);
    req.once('aborted', onAborted);
    req.once('error', onError);
    req.once('close', onClose);
  });
}

function getAuthHeaders(
  req: http.IncomingMessage
): {
  timestamp: string;
  nonce: string;
  signature: string;
} | null {
  const timestamp = req.headers['x-broker-timestamp'];
  const nonce = req.headers['x-broker-nonce'];
  const signature = req.headers['x-broker-signature'];

  if (
    typeof timestamp !== 'string' ||
    typeof nonce !== 'string' ||
    typeof signature !== 'string'
  ) {
    return null;
  }

  return {
    timestamp,
    nonce,
    signature,
  };
}

function getContentLength(
  req: http.IncomingMessage
): number | null {
  const raw = req.headers['content-length'];

  if (raw === undefined) {
    return null;
  }

  if (
    typeof raw !== 'string' ||
    !/^(0|[1-9][0-9]*)$/.test(raw)
  ) {
    throw new HttpBodyError(
      'Invalid Content-Length header',
      400
    );
  }

  const value = Number(raw);

  if (!Number.isSafeInteger(value)) {
    throw new HttpBodyError(
      'Invalid Content-Length header',
      400
    );
  }

  return value;
}

function decodeUtf8(body: Buffer): string {
  try {
    return new TextDecoder('utf-8', {
      fatal: true,
    }).decode(body);
  } catch {
    throw new HttpBodyError(
      'Request body is not valid UTF-8',
      400
    );
  }
}

function isJsonContentType(
  value: string | undefined
): boolean {
  if (!value) {
    return false;
  }

  return /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(
    value.trim()
  );
}

function createHandler(
  options: BrokerHttpServerOptions,
  bodyTimeoutMs: number
): http.RequestListener {
  return async (req, res) => {
    if (hasDuplicateHeaders(req)) {
      rejectRequest(
        req,
        res,
        400,
        'DUPLICATE_HEADERS',
        'Duplicate security-sensitive headers are not allowed'
      );
      return;
    }

    if (req.method !== 'POST') {
      rejectRequest(
        req,
        res,
        405,
        'METHOD_NOT_ALLOWED',
        'Only POST requests are supported'
      );
      return;
    }

    if (req.url !== EXECUTION_PATH) {
      rejectRequest(
        req,
        res,
        404,
        'NOT_FOUND',
        'Endpoint not found'
      );
      return;
    }

    if (!isJsonContentType(req.headers['content-type'])) {
      rejectRequest(
        req,
        res,
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'Content-Type must be application/json'
      );
      return;
    }

    const transferEncoding =
      req.headers['transfer-encoding'];

    const rawContentLength =
      req.headers['content-length'];

    if (
      transferEncoding !== undefined &&
      rawContentLength !== undefined
    ) {
      rejectRequest(
        req,
        res,
        400,
        'INVALID_FRAMING',
        'Content-Length and Transfer-Encoding cannot be combined'
      );
      return;
    }

    if (
      transferEncoding !== undefined &&
      transferEncoding !== 'chunked'
    ) {
      rejectRequest(
        req,
        res,
        400,
        'INVALID_FRAMING',
        'Unsupported Transfer-Encoding'
      );
      return;
    }

    let contentLength: number | null;

    try {
      contentLength = getContentLength(req);
    } catch (error) {
      const bodyError = error as HttpBodyError;

      rejectRequest(
        req,
        res,
        bodyError.statusCode,
        'INVALID_CONTENT_LENGTH',
        bodyError.message
      );
      return;
    }

    if (
      contentLength !== null &&
      contentLength > MAX_BODY_BYTES
    ) {
      rejectRequest(
        req,
        res,
        413,
        'REQUEST_TOO_LARGE',
        'Request body exceeds maximum size'
      );
      return;
    }

    const authHeaders = getAuthHeaders(req);

    if (!authHeaders) {
      rejectRequest(
        req,
        res,
        401,
        'UNAUTHORIZED',
        'Broker authentication failed'
      );
      return;
    }

    let rawBody: Buffer;

    try {
      rawBody = await readRawBody(req, bodyTimeoutMs);
    } catch (error) {
      const bodyError = error instanceof HttpBodyError
        ? error
        : new HttpBodyError(
          'Request body could not be read',
          400
        );

      rejectRequest(
        req,
        res,
        bodyError.statusCode,
        bodyError.statusCode === 408
          ? 'REQUEST_TIMEOUT'
          : bodyError.statusCode === 413
            ? 'REQUEST_TOO_LARGE'
            : 'INVALID_BODY',
        bodyError.message
      );

      return;
    }

    try {
      await verifyBrokerRequest(
        options.secret,
        {
          method: req.method,
          path: EXECUTION_PATH,
          body: rawBody,
          headers: authHeaders,
        },
        options.replayStore
      );
    } catch (error) {
      if (error instanceof BrokerAuthError) {
        const replayed =
          error.code === 'REPLAYED_REQUEST';

        rejectRequest(
          req,
          res,
          401,
          replayed ? 'REPLAYED_REQUEST' : 'UNAUTHORIZED',
          'Broker authentication failed'
        );

        return;
      }

      // Infrastructure failure, such as PostgreSQL being
      // unavailable. Never execute the requested tool.
      rejectRequest(
        req,
        res,
        503,
        'SERVICE_UNAVAILABLE',
        'Broker authentication service is temporarily unavailable'
      );

      return;
    }

    // Request authentication succeeded.
    // Authenticated responses can now be signed.
    const responseAuth: ResponseAuthOptions = {
      secret: options.secret,
      method: req.method!,
      path: EXECUTION_PATH,
      requestAuth: {
        timestamp: authHeaders.timestamp,
        nonce: authHeaders.nonce,
      },
    };

    let parsedBody: unknown;

    try {
      const text = decodeUtf8(rawBody);
      parsedBody = JSON.parse(text);
    } catch {
      rejectRequest(
        req,
        res,
        400,
        'INVALID_JSON',
        'Request body must contain valid UTF-8 JSON',
        responseAuth
      );
      return;
    }

    let validatedRequest;

    try {
      validatedRequest =
        validateBrokerExecutionRequest(parsedBody);
    } catch (error) {
      const protocolError =
        error instanceof BrokerProtocolError
          ? error
          : null;

      rejectRequest(
        req,
        res,
        400,
        protocolError?.code === 'UNSUPPORTED_VERSION'
          ? 'UNSUPPORTED_VERSION'
          : 'INVALID_REQUEST',
        protocolError?.message ?? 'Invalid broker request',
        responseAuth
      );

      return;
    }

    try {
      const executionResponse =
        await options.executionService.execute(
          validatedRequest
        );

      const validatedResponse =
        validateBrokerExecutionResponse(
          executionResponse,
          validatedRequest.requestId
        );

      sendJson(
        res,
        200,
        validatedResponse,
        responseAuth
      );
    } catch {
      rejectRequest(
        req,
        res,
        500,
        'INTERNAL_ERROR',
        'Broker request could not be completed',
        responseAuth
      );
    }
  };
}

export function createBrokerHttpServer(
  options: BrokerHttpServerOptions
): http.Server {
  if (
    !options ||
    typeof options.secret !== 'string' ||
    Buffer.byteLength(options.secret, 'utf8') < 32 ||
    !options.replayStore ||
    typeof options.replayStore.consume !== 'function' ||
    !options.executionService
  ) {
    throw new Error('Invalid broker HTTP server configuration');
  }

  const bodyTimeoutMs = getBodyTimeout(
    options.bodyTimeoutMs
  );

  const server = http.createServer(
    createHandler(options, bodyTimeoutMs)
  );

  server.headersTimeout = HEADER_TIMEOUT_MS;
  server.requestTimeout = bodyTimeoutMs + HEADER_TIMEOUT_MS;
  server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS;
  server.maxHeadersCount = 32;

  return server;
}
