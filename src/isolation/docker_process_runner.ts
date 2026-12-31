
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';

export interface DockerProcessResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface DockerProcessOptions {
  timeoutMs: number;
  maxOutputBytes: number;
  containerName?: string;
}

export interface DockerProcessRunnerLike {
  run(
    args: string[],
    input: string,
    options: DockerProcessOptions
  ): Promise<DockerProcessResult>;
}

type DockerProcessErrorCode =
  | 'TIMEOUT'
  | 'OUTPUT_LIMIT'
  | 'PROCESS_ERROR'
  | 'NON_ZERO_EXIT'
  | 'CLEANUP_FAILED';

export class DockerProcessError extends Error {
  public readonly code: DockerProcessErrorCode;

  constructor(message: string, code: DockerProcessErrorCode) {
    super(message);
    this.name = 'DockerProcessError';
    this.code = code;
  }
}

export class DockerProcessRunner {
  private readonly dockerPath: string;
  private readonly spawnProcess: typeof spawn;
  private readonly cleanupTimeoutMs: number;

  constructor(
    dockerPath = 'docker',
    spawnProcess: typeof spawn = spawn,
    cleanupTimeoutMs = 5000
  ) {
    if (
      !Number.isSafeInteger(cleanupTimeoutMs) ||
      cleanupTimeoutMs <= 0
    ) {
      throw new Error('Invalid cleanup timeout');
    }

    this.dockerPath = dockerPath;
    this.spawnProcess = spawnProcess;
    this.cleanupTimeoutMs = cleanupTimeoutMs;
  }

  private validateContainerName(name: string): void {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(name)) {
      throw new DockerProcessError(
        'Invalid container name for cleanup',
        'CLEANUP_FAILED'
      );
    }
  }

  private async cleanupContainer(name?: string): Promise<void> {
    if (!name) {
      return;
    }

    this.validateContainerName(name);

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      let stderr = '';

      let cleanupProcess: ChildProcess;

      try {
        cleanupProcess = this.spawnProcess(
          this.dockerPath,
          ['rm', '-f', name],
          {
            shell: false,
            windowsHide: true,
            stdio: ['ignore', 'ignore', 'pipe'],
          }
        );
      } catch (error) {
        reject(
          new DockerProcessError(
            `Docker cleanup could not start: ${(error as Error).message}`,
            'CLEANUP_FAILED'
          )
        );
        return;
      }

      const finish = (error?: Error): void => {
        if (settled) {
          return;
        }

        settled = true;
        clearTimeout(timer);

        if (error) {
          reject(error);
        } else {
          resolve();
        }
      };

      const timer = setTimeout(() => {
        try {
          cleanupProcess.kill();
        } catch {
          // Ensure cleanup timeout always settles the promise.
        }

        finish(
          new DockerProcessError(
            'Docker container cleanup timed out',
            'CLEANUP_FAILED'
          )
        );
      }, this.cleanupTimeoutMs);

      cleanupProcess.stderr?.on('data', (chunk: Buffer) => {
        if (settled) {
          return;
        }

        // Cleanup diagnostics are intentionally bounded.
        if (stderr.length < 4096) {
          stderr += chunk
            .toString('utf8')
            .slice(0, 4096 - stderr.length);
        }
      });

      cleanupProcess.once('error', (error) => {
        finish(
          new DockerProcessError(
            `Docker cleanup could not start: ${error.message}`,
            'CLEANUP_FAILED'
          )
        );
      });

      cleanupProcess.once('close', (code) => {
        if (settled) {
          return;
        }

        if (code === 0) {
          finish();
          return;
        }

        // Docker can return a non-zero code when the container
        // has already been removed. Only accept this specific case.
        if (/no such container/i.test(stderr)) {
          finish();
          return;
        }

        finish(
          new DockerProcessError(
            `Docker cleanup failed with exit code ${code}: ${stderr.slice(0, 1000)}`,
            'CLEANUP_FAILED'
          )
        );
      });
    });
  }

  async run(
    args: string[],
    input: string,
    options: DockerProcessOptions
  ): Promise<DockerProcessResult> {
    if (
      !Number.isFinite(options.timeoutMs) ||
      options.timeoutMs <= 0
    ) {
      throw new Error('Invalid process timeout');
    }

    if (
      !Number.isSafeInteger(options.maxOutputBytes) ||
      options.maxOutputBytes <= 0
    ) {
      throw new Error('Invalid output limit');
    }

    if (
      !Array.isArray(args) ||
      args.some((arg) => typeof arg !== 'string')
    ) {
      throw new Error('Invalid Docker arguments');
    }

    if (options.containerName) {
      this.validateContainerName(options.containerName);
    }

    let child: ChildProcess | undefined;
    let stdout = '';
    let stderr = '';
    let outputBytes = 0;
    let settled = false;

    return new Promise<DockerProcessResult>((resolve, reject) => {
      const finish = async (
        error?: Error,
        result?: DockerProcessResult
      ): Promise<void> => {
        if (settled) {
          return;
        }

        settled = true;
        clearTimeout(timer);

        if (error) {
          try {
            child?.kill();
          } catch {
            // Continue container cleanup if Docker CLI termination fails.
          }

          try {
            await this.cleanupContainer(options.containerName);
          } catch (cleanupError) {
            reject(
              new DockerProcessError(
                `${error.message}; cleanup also failed: ${(cleanupError as Error).message}`,
                'CLEANUP_FAILED'
              )
            );
            return;
          }

          reject(error);
          return;
        }

        try {
          await this.cleanupContainer(options.containerName);
          resolve(result!);
        } catch (cleanupError) {
          reject(
            new DockerProcessError(
              `Execution completed but cleanup failed: ${(cleanupError as Error).message}`,
              'CLEANUP_FAILED'
            )
          );
        }
      };

      const timer = setTimeout(() => {
        void finish(
          new DockerProcessError(
            'Docker execution timed out',
            'TIMEOUT'
          )
        );
      }, options.timeoutMs);

      try {
        child = this.spawnProcess(this.dockerPath, args, {
          shell: false,
          windowsHide: true,
          stdio: ['pipe', 'pipe', 'pipe'],
        });

        child.stdout?.on('data', (chunk: Buffer) => {
          if (settled) {
            return;
          }

          outputBytes += chunk.length;

          if (outputBytes > options.maxOutputBytes) {
            void finish(
              new DockerProcessError(
                'Docker output limit exceeded',
                'OUTPUT_LIMIT'
              )
            );
            return;
          }

          stdout += chunk.toString('utf8');
        });

        child.stderr?.on('data', (chunk: Buffer) => {
          if (settled) {
            return;
          }

          outputBytes += chunk.length;

          if (outputBytes > options.maxOutputBytes) {
            void finish(
              new DockerProcessError(
                'Docker output limit exceeded',
                'OUTPUT_LIMIT'
              )
            );
            return;
          }

          stderr += chunk.toString('utf8');
        });

        child.once('error', (error) => {
          void finish(
            new DockerProcessError(
              `Unable to start Docker: ${error.message}`,
              'PROCESS_ERROR'
            )
          );
        });

        child.once('close', (code) => {
          if (settled) {
            return;
          }

          if (code !== 0) {
            void finish(
              new DockerProcessError(
                `Docker exited with code ${code}: ${stderr.slice(0, 1000)}`,
                'NON_ZERO_EXIT'
              )
            );
            return;
          }

          void finish(undefined, {
            stdout,
            stderr,
            exitCode: code ?? 0,
          });
        });

        child.stdin?.on('error', () => {
          // The close event determines the final process result.
        });

        child.stdin?.end(input, 'utf8');
      } catch (error) {
        void finish(
          new DockerProcessError(
            `Docker process failed: ${(error as Error).message}`,
            'PROCESS_ERROR'
          )
        );
      }
    });
  }
}
