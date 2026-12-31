
import type {
  ContainerExecutor,
} from '../types.ts';

import {
  BrokerRegistryError,
  BrokerToolRegistry,
} from './registry.ts';

import {
  BrokerProtocolError,
  validateBrokerExecutionRequest,
} from './protocol.ts';

import type {
  BrokerExecutionResponse,
} from './protocol.ts';

export class BrokerExecutionService {
  private readonly registry: BrokerToolRegistry;
  private readonly executor: ContainerExecutor;

  constructor(
    registry: BrokerToolRegistry,
    executor: ContainerExecutor
  ) {
    this.registry = registry;
    this.executor = executor;
  }

  async execute(
    value: unknown
  ): Promise<BrokerExecutionResponse> {
    // Reject malformed messages before looking up or executing tools.
    const request = validateBrokerExecutionRequest(value);

    let definition;

    try {
      definition = this.registry.get(request.toolId);
    } catch (error) {
      if (
        error instanceof BrokerRegistryError &&
        error.code === 'TOOL_NOT_FOUND'
      ) {
        return {
          version: request.version,
          requestId: request.requestId,
          success: false,
          error: {
            code: 'TOOL_NOT_FOUND',
            message: 'Requested tool is not registered',
          },
        };
      }

      throw error;
    }

    // Apply the registered tool's input limit, not a caller-supplied limit.
    let inputBytes: number;

    try {
      inputBytes = Buffer.byteLength(
        JSON.stringify(request.input),
        'utf8'
      );
    } catch {
      throw new BrokerProtocolError(
        'Tool input cannot be serialized',
        'INVALID_REQUEST'
      );
    }

    if (inputBytes > definition.config.maxInputBytes) {
      return {
        version: request.version,
        requestId: request.requestId,
        success: false,
        error: {
          code: 'INPUT_TOO_LARGE',
          message: 'Tool input exceeds its registered limit',
        },
      };
    }

    try {
      const result = await this.executor.execute(
        definition.config as import('../types.ts').ContainerToolConfig,
        request.input,
        request.toolId
      );

      return {
        version: request.version,
        requestId: request.requestId,
        success: true,
        result: {
          stdout: result.stdout,
          stderr: result.stderr,
          exitCode: result.exitCode,
        },
      };
    } catch {
      // Do not expose Docker paths, daemon details, or internal exceptions.
      return {
        version: request.version,
        requestId: request.requestId,
        success: false,
        error: {
          code: 'EXECUTION_FAILED',
          message: 'Isolated tool execution failed',
        },
      };
    }
  }
}
