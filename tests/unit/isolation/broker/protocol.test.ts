import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BROKER_LIMITS,
  BROKER_PROTOCOL_VERSION,
  BrokerProtocolError,
  validateBrokerExecutionRequest,
  validateBrokerExecutionResponse,
  validateBrokerRequestBytes,
} from '../../../../src/isolation/broker/protocol.ts';

const validRequest = {
  version: BROKER_PROTOCOL_VERSION,
  requestId: 'request-123',
  toolId: 'document.parser',
  input: {
    filename: 'sample.pdf',
  },
};

const validSuccessResponse = {
  version: BROKER_PROTOCOL_VERSION,
  requestId: 'request-123',
  success: true,
  result: {
    stdout: 'completed',
    stderr: '',
    exitCode: 0,
  },
};

describe('Broker Protocol', () => {
  it('accepts a valid execution request', () => {
    const result = validateBrokerExecutionRequest(validRequest);

    assert.equal(result.requestId, 'request-123');
    assert.equal(result.toolId, 'document.parser');
    assert.deepEqual(result.input, {
      filename: 'sample.pdf',
    });
  });

  it('rejects non-object requests', () => {
    assert.throws(
      () => validateBrokerExecutionRequest(null),
      BrokerProtocolError
    );

    assert.throws(
      () => validateBrokerExecutionRequest([]),
      BrokerProtocolError
    );
  });

  it('rejects requests containing unknown fields', () => {
    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        dockerCommand: 'privileged-command',
      }),
      /unknown fields/
    );
  });

  it('rejects unsupported protocol versions', () => {
    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        version: 99,
      }),
      /Unsupported broker protocol version/
    );
  });

  it('rejects invalid request and tool identifiers', () => {
    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        requestId: '../invalid',
      }),
      /Invalid request ID/
    );

    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        toolId: '   ',
      }),
      /Invalid tool ID/
    );
  });

  it('rejects non-object tool input', () => {
    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        input: [],
      }),
      /Tool input must be a JSON object/
    );
  });

  it('rejects oversized tool input', () => {
    const oversizedInput = {
      data: 'x'.repeat(BROKER_LIMITS.maxInputBytes + 1),
    };

    assert.throws(
      () => validateBrokerExecutionRequest({
        ...validRequest,
        input: oversizedInput,
      }),
      (error: unknown) =>
        error instanceof BrokerProtocolError &&
        error.code === 'INPUT_TOO_LARGE'
    );
  });

  it('enforces the maximum request byte limit', () => {
    assert.doesNotThrow(() =>
      validateBrokerRequestBytes(
        BROKER_LIMITS.maxRequestBytes
      )
    );

    assert.throws(
      () => validateBrokerRequestBytes(
        BROKER_LIMITS.maxRequestBytes + 1
      ),
      (error: unknown) =>
        error instanceof BrokerProtocolError &&
        error.code === 'REQUEST_TOO_LARGE'
    );
  });

  it('rejects invalid request byte lengths', () => {
    for (const length of [-1, 1.5, Number.NaN, Infinity]) {
      assert.throws(
        () => validateBrokerRequestBytes(length),
        BrokerProtocolError
      );
    }
  });

  it('accepts a valid successful execution response', () => {
    const result = validateBrokerExecutionResponse(
      validSuccessResponse,
      'request-123'
    );

    assert.equal(result.success, true);
    assert.equal(result.result?.exitCode, 0);
  });

  it('accepts a valid error response', () => {
    const response = {
      version: BROKER_PROTOCOL_VERSION,
      requestId: 'request-123',
      success: false,
      error: {
        code: 'EXECUTION_FAILED',
        message: 'Tool execution failed',
      },
    };

    const result = validateBrokerExecutionResponse(
      response,
      'request-123'
    );

    assert.equal(result.success, false);
    assert.equal(result.error?.code, 'EXECUTION_FAILED');
  });

  it('rejects a response with a mismatched request ID', () => {
    assert.throws(
      () => validateBrokerExecutionResponse(
        validSuccessResponse,
        'different-request'
      ),
      /request ID mismatch/
    );
  });

  it('rejects responses containing unknown fields', () => {
    assert.throws(
      () => validateBrokerExecutionResponse(
        {
          ...validSuccessResponse,
          privileged: true,
        },
        'request-123'
      ),
      /unknown fields/
    );
  });

  it('rejects malformed execution results', () => {
    assert.throws(
      () => validateBrokerExecutionResponse(
        {
          ...validSuccessResponse,
          result: {
            stdout: 'output',
            stderr: '',
            exitCode: -1,
          },
        },
        'request-123'
      ),
      /Invalid execution result/
    );
  });

  it('rejects oversized execution output', () => {
    assert.throws(
      () => validateBrokerExecutionResponse(
        {
          ...validSuccessResponse,
          result: {
            stdout: 'x'.repeat(
              BROKER_LIMITS.maxOutputBytes + 1
            ),
            stderr: '',
            exitCode: 0,
          },
        },
        'request-123'
      ),
      /output exceeds maximum size/
    );
  });

  it('rejects an error response with an invalid error object', () => {
    assert.throws(
      () => validateBrokerExecutionResponse(
        {
          version: BROKER_PROTOCOL_VERSION,
          requestId: 'request-123',
          success: false,
          error: {
            code: '',
            message: 'Failure',
          },
        },
        'request-123'
      ),
      /Invalid broker error response/
    );
  });
});
