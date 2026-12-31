
import type { ContainerToolConfig } from '../types.ts';
import { BROKER_LIMITS } from './protocol.ts';

export interface BrokerToolDefinition {
  readonly toolId: string;
  readonly config: Readonly<ContainerToolConfig>;
}

export class BrokerRegistryError extends Error {
  public readonly code:
    | 'INVALID_TOOL_ID'
    | 'INVALID_CONFIG'
    | 'DUPLICATE_TOOL'
    | 'TOOL_NOT_FOUND';

  constructor(
    message: string,
    code:
      | 'INVALID_TOOL_ID'
      | 'INVALID_CONFIG'
      | 'DUPLICATE_TOOL'
      | 'TOOL_NOT_FOUND'
  ) {
    super(message);
    this.name = 'BrokerRegistryError';
    this.code = code;
  }
}

const CONFIG_KEYS = [
  'image',
  'expectedDigest',
  'timeoutMs',
  'maxInputBytes',
  'maxOutputBytes',
  'cpus',
  'memoryLimitMb',
  'pidsLimit',
] as const;

function validateToolId(toolId: unknown): asserts toolId is string {
  if (
    typeof toolId !== 'string' ||
    toolId.length === 0 ||
    toolId.length > BROKER_LIMITS.maxToolIdLength ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/.test(toolId)
  ) {
    throw new BrokerRegistryError(
      'Invalid broker tool ID',
      'INVALID_TOOL_ID'
    );
  }
}

function validateConfig(config: ContainerToolConfig): void {
  if (
    config === null ||
    typeof config !== 'object' ||
    Array.isArray(config)
  ) {
    throw new BrokerRegistryError(
      'Tool configuration must be an object',
      'INVALID_CONFIG'
    );
  }

  const actualKeys = Object.keys(config);

  if (
    actualKeys.length !== CONFIG_KEYS.length ||
    actualKeys.some(
      (key) => !CONFIG_KEYS.includes(
        key as (typeof CONFIG_KEYS)[number]
      )
    )
  ) {
    throw new BrokerRegistryError(
      'Tool configuration contains missing or unknown fields',
      'INVALID_CONFIG'
    );
  }

  if (
    typeof config.image !== 'string' ||
    !/^[a-zA-Z0-9._/:@-]+$/.test(config.image) ||
    !config.image.includes('@sha256:')
  ) {
    throw new BrokerRegistryError(
      'Tool image must use an immutable SHA-256 digest',
      'INVALID_CONFIG'
    );
  }

  if (
    typeof config.expectedDigest !== 'string' ||
    !/^sha256:[a-f0-9]{64}$/i.test(config.expectedDigest)
  ) {
    throw new BrokerRegistryError(
      'Expected image digest must be a complete SHA-256 digest',
      'INVALID_CONFIG'
    );
  }

  const imageDigest = config.image.split('@').at(-1);

  if (
    imageDigest?.toLowerCase() !==
    config.expectedDigest.toLowerCase()
  ) {
    throw new BrokerRegistryError(
      'Image digest does not match expected digest',
      'INVALID_CONFIG'
    );
  }

  if (
    !Number.isSafeInteger(config.timeoutMs) ||
    config.timeoutMs <= 0 ||
    config.timeoutMs > BROKER_LIMITS.maxTimeoutMs ||
    !Number.isSafeInteger(config.maxInputBytes) ||
    config.maxInputBytes <= 0 ||
    config.maxInputBytes > BROKER_LIMITS.maxInputBytes ||
    !Number.isSafeInteger(config.maxOutputBytes) ||
    config.maxOutputBytes <= 0 ||
    config.maxOutputBytes > BROKER_LIMITS.maxOutputBytes ||
    !Number.isFinite(config.cpus) ||
    config.cpus <= 0 ||
    config.cpus > BROKER_LIMITS.maxCpuLimit ||
    !Number.isSafeInteger(config.memoryLimitMb) ||
    config.memoryLimitMb < 32 ||
    config.memoryLimitMb > BROKER_LIMITS.maxMemoryLimitMb ||
    !Number.isSafeInteger(config.pidsLimit) ||
    config.pidsLimit < 1 ||
    config.pidsLimit > BROKER_LIMITS.maxPidsLimit
  ) {
    throw new BrokerRegistryError(
      'Tool resource or execution limits are invalid',
      'INVALID_CONFIG'
    );
  }
}

export class BrokerToolRegistry {
  private readonly tools = new Map<
    string,
    BrokerToolDefinition
  >();

  register(
    toolId: string,
    config: ContainerToolConfig
  ): void {
    validateToolId(toolId);

    if (this.tools.has(toolId)) {
      throw new BrokerRegistryError(
        `Tool '${toolId}' is already registered`,
        'DUPLICATE_TOOL'
      );
    }

    validateConfig(config);

    // Copy and freeze trusted configuration.
    // Never retain the caller's mutable object.
    const trustedConfig = Object.freeze({
      image: config.image,
      expectedDigest: config.expectedDigest,
      timeoutMs: config.timeoutMs,
      maxInputBytes: config.maxInputBytes,
      maxOutputBytes: config.maxOutputBytes,
      cpus: config.cpus,
      memoryLimitMb: config.memoryLimitMb,
      pidsLimit: config.pidsLimit,
    });

    const definition: BrokerToolDefinition = Object.freeze({
      toolId,
      config: trustedConfig,
    });

    this.tools.set(toolId, definition);
  }

  get(toolId: string): BrokerToolDefinition {
    validateToolId(toolId);

    const definition = this.tools.get(toolId);

    if (!definition) {
      throw new BrokerRegistryError(
        `Tool '${toolId}' is not registered`,
        'TOOL_NOT_FOUND'
      );
    }

    return definition;
  }

  has(toolId: string): boolean {
    return this.tools.has(toolId);
  }

  listToolIds(): string[] {
    return [...this.tools.keys()].sort();
  }

  get size(): number {
    return this.tools.size;
  }
}
