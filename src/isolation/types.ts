
export interface ContainerToolConfig {
  /**
   * Immutable Docker image reference.
   * Must include a SHA-256 digest.
   */
  image: string;

  /**
   * Expected SHA-256 digest of the image.
   */
  expectedDigest: string;

  /**
   * Maximum execution duration.
   */
  timeoutMs: number;

  /**
   * Maximum JSON input size in bytes.
   */
  maxInputBytes: number;

  /**
   * Maximum combined stdout and stderr size.
   */
  maxOutputBytes: number;

  /**
   * CPU allocation.
   */
  cpus: number;

  /**
   * Memory limit in megabytes.
   */
  memoryLimitMb: number;

  /**
   * Maximum number of processes.
   */
  pidsLimit: number;
}

export interface ContainerExecutionResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface ContainerExecutor {
  execute(
    config: ContainerToolConfig,
    input: Record<string, unknown>,
    toolId?: string
  ): Promise<ContainerExecutionResult>;
}