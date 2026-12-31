
import crypto from 'node:crypto';

import {
  DockerProcessRunner,
  DockerProcessError,
} from './docker_process_runner.ts';

import type {
  DockerProcessRunnerLike,
} from './docker_process_runner.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from './types.ts';

export class ContainerExecutorError extends Error {
  public readonly code:
    | 'INVALID_CONFIG'
    | 'INVALID_IMAGE'
    | 'DIGEST_MISMATCH'
    | 'INPUT_TOO_LARGE'
    | 'EXECUTION_FAILED';

  constructor(
    message: string,
    code:
      | 'INVALID_CONFIG'
      | 'INVALID_IMAGE'
      | 'DIGEST_MISMATCH'
      | 'INPUT_TOO_LARGE'
      | 'EXECUTION_FAILED'
  ) {
    super(message);
    this.name = 'ContainerExecutorError';
    this.code = code;
  }
}

export class DockerContainerExecutor implements ContainerExecutor {
  private readonly runner: DockerProcessRunnerLike;

  constructor(
    runner: DockerProcessRunnerLike = new DockerProcessRunner()
  ) {
    this.runner = runner;
  }

  private validateConfig(config: ContainerToolConfig): void {
    if (
      !config ||
      typeof config.image !== 'string' ||
      typeof config.expectedDigest !== 'string'
    ) {
      throw new ContainerExecutorError(
        'Invalid container configuration',
        'INVALID_CONFIG'
      );
    }

    if (
      !/^sha256:[a-f0-9]{64}$/i.test(config.expectedDigest)
    ) {
      throw new ContainerExecutorError(
        'Expected digest must be a complete SHA-256 digest',
        'INVALID_IMAGE'
      );
    }

    if (
      !/^[a-zA-Z0-9._/:@-]+$/.test(config.image) ||
      !config.image.includes('@sha256:')
    ) {
      throw new ContainerExecutorError(
        'Container image must use a pinned SHA-256 digest',
        'INVALID_IMAGE'
      );
    }

    const imageDigest = config.image.split('@').at(-1);

    if (
      imageDigest?.toLowerCase() !==
      config.expectedDigest.toLowerCase()
    ) {
      throw new ContainerExecutorError(
        'Image digest does not match expected digest',
        'DIGEST_MISMATCH'
      );
    }

    const imageRepository = config.image.split('@')[0];

    if (
      !imageRepository ||
      imageRepository.startsWith('/') ||
      imageRepository.endsWith('/') ||
      imageRepository.includes('//')
    ) {
      throw new ContainerExecutorError(
        'Invalid container image repository',
        'INVALID_IMAGE'
      );
    }

    if (
      !Number.isFinite(config.timeoutMs) ||
      config.timeoutMs <= 0 ||
      config.timeoutMs > 120_000 ||
      !Number.isSafeInteger(config.maxInputBytes) ||
      config.maxInputBytes <= 0 ||
      !Number.isSafeInteger(config.maxOutputBytes) ||
      config.maxOutputBytes <= 0 ||
      !Number.isFinite(config.cpus) ||
      config.cpus <= 0 ||
      config.cpus > 4 ||
      !Number.isSafeInteger(config.memoryLimitMb) ||
      config.memoryLimitMb < 32 ||
      config.memoryLimitMb > 4096 ||
      !Number.isSafeInteger(config.pidsLimit) ||
      config.pidsLimit < 1 ||
      config.pidsLimit > 256
    ) {
      throw new ContainerExecutorError(
        'Container resource or execution limits are invalid',
        'INVALID_CONFIG'
      );
    }
  }

  private async verifyImageDigest(
    image: string,
    expectedDigest: string
  ): Promise<void> {
    let result: Awaited<
      ReturnType<DockerProcessRunnerLike['run']>
    >;

    try {
      result = await this.runner.run(
        [
          'image',
          'inspect',
          '--format',
          '{{json .RepoDigests}}',
          image,
        ],
        '',
        {
          timeoutMs: 10_000,
          maxOutputBytes: 16 * 1024,
        }
      );
    } catch (error) {
      throw new ContainerExecutorError(
        `Unable to verify Docker image: ${(error as Error).message}`,
        'DIGEST_MISMATCH'
      );
    }

    let repoDigests: unknown;

    try {
      repoDigests = JSON.parse(result.stdout);
    } catch {
      throw new ContainerExecutorError(
        'Docker returned invalid image digest metadata',
        'DIGEST_MISMATCH'
      );
    }

    const expectedRepository = image.split('@')[0];

    if (
      !Array.isArray(repoDigests) ||
      !repoDigests.some((digest) => {
        if (typeof digest !== 'string') {
          return false;
        }

        const separator = digest.lastIndexOf('@');

        if (separator <= 0) {
          return false;
        }

        const repository = digest.slice(0, separator);
        const actualDigest = digest.slice(separator + 1);

        return (
          repository.toLowerCase() ===
            expectedRepository.toLowerCase() &&
          actualDigest.toLowerCase() ===
            expectedDigest.toLowerCase()
        );
      })
    ) {
      throw new ContainerExecutorError(
        'Docker image repository digest verification failed',
        'DIGEST_MISMATCH'
      );
    }
  }

  async execute(
    config: ContainerToolConfig,
    input: Record<string, unknown>
  ): Promise<ContainerExecutionResult> {
    this.validateConfig(config);

    if (
      typeof input !== 'object' ||
      input === null ||
      Array.isArray(input)
    ) {
      throw new ContainerExecutorError(
        'Container input must be a JSON object',
        'INVALID_CONFIG'
      );
    }

    let serializedInput: string;

    try {
      serializedInput = JSON.stringify(input);
    } catch {
      throw new ContainerExecutorError(
        'Container input cannot be serialized as JSON',
        'INVALID_CONFIG'
      );
    }

    const inputBytes = Buffer.byteLength(
      serializedInput,
      'utf8'
    );

    if (inputBytes > config.maxInputBytes) {
      throw new ContainerExecutorError(
        'Container input size limit exceeded',
        'INPUT_TOO_LARGE'
      );
    }

    await this.verifyImageDigest(
      config.image,
      config.expectedDigest
    );

    const containerName =
      `firewall-tool-${crypto.randomUUID()}`;

    const args = [
      'run',

      '--name',
      containerName,

      '--network',
      'none',

      '--read-only',

      '--cap-drop',
      'ALL',

      '--security-opt',
      'no-new-privileges:true',

      '--memory',
      `${config.memoryLimitMb}m`,

      '--cpus',
      String(config.cpus),

      '--pids-limit',
      String(config.pidsLimit),

      '--user',
      '65532:65532',

      '--tmpfs',
      '/tmp:rw,noexec,nosuid,size=16m',

      '--init',

      '--interactive',

      config.image,
    ];

    try {
      const result = await this.runner.run(
        args,
        serializedInput,
        {
          timeoutMs: config.timeoutMs,
          maxOutputBytes: config.maxOutputBytes,
          containerName,
        }
      );

      return {
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
      };
    } catch (error) {
      if (error instanceof DockerProcessError) {
        throw new ContainerExecutorError(
          `Isolated container execution failed: ${error.message}`,
          'EXECUTION_FAILED'
        );
      }

      throw error;
    }
  }
}
