import type { ContainerToolConfig } from './types.ts';

export interface TrustedContainerToolDefinition {
  readonly toolId: string;
  readonly config: Readonly<ContainerToolConfig>;
}

/**
 * Single source of truth for trusted container tools.
 *
 * Add a tool only after verifying its immutable Docker image digest
 * and approving its execution/resource limits.
 */
export const TRUSTED_CONTAINER_TOOLS: readonly TrustedContainerToolDefinition[] =
  Object.freeze([]);