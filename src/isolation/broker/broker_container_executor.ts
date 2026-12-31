
import { randomUUID } from 'node:crypto';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../types.ts';

import {
  signBrokerRequest,
  verifyBrokerResponse,
} from './auth.ts';

import {
  BROKER_LIMITS,
  BROKER_PROTOCOL_VERSION,
  validateBrokerExecutionRequest,
  validateBrokerExecutionResponse,
} from './protocol.ts';

const EXECUTION_PATH = '/execute';

const RESPONSE_SIGNATURE_HEADER =
  'x-broker-response-signature';

// JSON may expand control characters to six bytes per input byte.
// The additional allowance covers protocol metadata and error envelopes.
const MAX_BROKER_RESPONSE_BYTES =
  BROKER_LIMITS.maxOutputBytes * 6 + 16 * 1024;

export interface BrokerContainerExecutorOptions {
  baseUrl: string;
  secret: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class BrokerTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BrokerTransportError';
  }
}

async function readBoundedResponseBody(
  response: Response,
  maxBytes: number
): Promise<string> {
  if (!response.body) {
    throw new BrokerTransportError(
      'Could not read broker response'
    );
  }

  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      if (!(value instanceof Uint8Array)) {
        throw new BrokerTransportError(
          'Broker returned an invalid response stream'
        );
      }

      totalBytes += value.byteLength;

      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // Preserve the original size-limit error.
        }

        throw new BrokerTransportError(
          'Broker response exceeds maximum size'
        );
      }

      chunks.push(Buffer.from(value));
    }
  } catch (error) {
    if (error instanceof BrokerTransportError) {
      throw error;
    }

    throw new BrokerTransportError(
      'Could not read broker response'
    );
  } finally {
    reader.releaseLock();
  }

  try {
    const bytes = Buffer.concat(chunks, totalBytes);

    return new TextDecoder('utf-8', {
      fatal: true,
    }).decode(bytes);
  } catch {
    throw new BrokerTransportError(
      'Broker response is not valid UTF-8'
    );
  }
}

export class BrokerContainerExecutor
  implements ContainerExecutor
{
  private readonly baseUrl: URL;
  private readonly secret: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: BrokerContainerExecutorOptions) {
    if (!options || typeof options !== 'object') {
      throw new Error('Broker executor options are required');
    }

    if (
      typeof options.baseUrl !== 'string' ||
      options.baseUrl.trim().length === 0
    ) {
      throw new Error('Broker base URL is required');
    }

    if (
      typeof options.secret !== 'string' ||
      Buffer.byteLength(options.secret, 'utf8') < 32
    ) {
      throw new Error(
        'Broker secret must contain at least 32 bytes'
      );
    }

    const parsedUrl = new URL(options.baseUrl);

    if (
      parsedUrl.protocol !== 'https:' &&
      !(
        parsedUrl.protocol === 'http:' &&
        (
          parsedUrl.hostname === 'localhost' ||
          parsedUrl.hostname === '127.0.0.1' ||
          parsedUrl.hostname === '[::1]'
        )
      )
    ) {
      throw new Error(
        'Broker transport requires HTTPS outside localhost'
      );
    }

    if (
      parsedUrl.username ||
      parsedUrl.password ||
      parsedUrl.search ||
      parsedUrl.hash ||
      (parsedUrl.pathname !== '/' && parsedUrl.pathname !== '')
    ) {
      throw new Error(
        'Broker base URL must contain only an origin'
      );
    }

    const timeoutMs = options.timeoutMs ?? 30_000;

    if (
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 100 ||
      timeoutMs > BROKER_LIMITS.maxTimeoutMs
    ) {
      throw new Error('Invalid broker client timeout');
    }

    this.baseUrl = parsedUrl;
    this.secret = options.secret;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async execute(
    _config: ContainerToolConfig,
    input: Record<string, unknown>,
    toolId?: string
  ): Promise<ContainerExecutionResult> {
    if (
      typeof toolId !== 'string' ||
      toolId.length === 0
    ) {
      throw new BrokerTransportError(
        'Broker tool ID is required'
      );
    }

    const request = {
      version: BROKER_PROTOCOL_VERSION,
      requestId: randomUUID(),
      toolId,
      input,
    };

    const validatedRequest =
      validateBrokerExecutionRequest(request);

    const requestBody = JSON.stringify(validatedRequest);

    const requestBytes = Buffer.byteLength(
      requestBody,
      'utf8'
    );

    if (requestBytes > BROKER_LIMITS.maxRequestBytes) {
      throw new BrokerTransportError(
        'Broker request exceeds maximum size'
      );
    }

    const auth = signBrokerRequest(
      this.secret,
      'POST',
      EXECUTION_PATH,
      requestBody
    );

    let response: Response;

    try {
      response = await this.fetchImpl(
        new URL(EXECUTION_PATH, this.baseUrl),
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'accept': 'application/json',
            'connection': 'close',
            'x-broker-timestamp': auth.timestamp,
            'x-broker-nonce': auth.nonce,
            'x-broker-signature': auth.signature,
          },
          body: requestBody,
          signal: AbortSignal.timeout(this.timeoutMs),
          redirect: 'error',
        }
      );
    } catch {
      throw new BrokerTransportError(
        'Broker request failed or timed out'
      );
    }

    const responseBody = await readBoundedResponseBody(
      response,
      MAX_BROKER_RESPONSE_BYTES
    );

    const responseSignature = response.headers.get(
      RESPONSE_SIGNATURE_HEADER
    );

    if (!responseSignature) {
      throw new BrokerTransportError(
        'Broker response is not authenticated'
      );
    }

    try {
      verifyBrokerResponse(
        this.secret,
        'POST',
        EXECUTION_PATH,
        response.status,
        {
          timestamp: auth.timestamp,
          nonce: auth.nonce,
        },
        responseBody,
        responseSignature
      );
    } catch {
      throw new BrokerTransportError(
        'Broker response authentication failed'
      );
    }

    let parsedResponse: unknown;

    try {
      parsedResponse = JSON.parse(responseBody);
    } catch {
      throw new BrokerTransportError(
        'Broker returned invalid JSON'
      );
    }

    // Authenticated non-200 responses use the HTTP server's
    // rejectRequest() envelope, not the execution protocol.
    if (response.status !== 200) {
      if (
        parsedResponse === null ||
        typeof parsedResponse !== 'object'
      ) {
        throw new BrokerTransportError(
          'Invalid broker error response'
        );
      }

      const errorBody = parsedResponse as Record<
        string,
        unknown
      >;

      if (
        Object.keys(errorBody).length !== 3 ||
        errorBody.success !== false ||
        typeof errorBody.error !== 'string' ||
        typeof errorBody.message !== 'string'
      ) {
        throw new BrokerTransportError(
          'Invalid broker error response'
        );
      }

      throw new BrokerTransportError(
        `Broker rejected execution: ${errorBody.error}`
      );
    }

    let validatedResponse;

    try {
      validatedResponse =
        validateBrokerExecutionResponse(
          parsedResponse,
          request.requestId
        );
    } catch {
      throw new BrokerTransportError(
        'Broker returned an invalid execution response'
      );
    }

    if (!validatedResponse.success) {
      throw new BrokerTransportError(
        `Broker execution failed: ${validatedResponse.error?.code ?? 'UNKNOWN'}`
      );
    }

    if (!validatedResponse.result) {
      throw new BrokerTransportError(
        'Broker response is missing execution results'
      );
    }

    return {
      stdout: validatedResponse.result.stdout,
      stderr: validatedResponse.result.stderr,
      exitCode: validatedResponse.result.exitCode,
    };
  }
}
