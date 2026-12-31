
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  DockerContainerExecutor,
  ContainerExecutorError,
} from '../../../src/isolation/container_executor.ts';

import type {
  DockerProcessRunnerLike,
  DockerProcessOptions,
  DockerProcessResult,
} from '../../../src/isolation/docker_process_runner.ts';

const DIGEST =
  'sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1';

const CONFIG = {
  image: `hello-world@${DIGEST}`,
  expectedDigest: DIGEST,
  timeoutMs: 10_000,
  maxInputBytes: 4096,
  maxOutputBytes: 16_384,
  cpus: 0.5,
  memoryLimitMb: 128,
  pidsLimit: 32,
};

class FakeDockerRunner implements DockerProcessRunnerLike {
  readonly calls: Array<{
    args: string[];
    input: string;
    options: DockerProcessOptions;
  }> = [];

  private readonly repoDigests: string[];
  private readonly executionResult: DockerProcessResult;
  private readonly inspectOutput?: string;

  constructor(
    repoDigests: string[] = [`hello-world@${DIGEST}`],
    executionResult: DockerProcessResult = {
      stdout: 'container output',
      stderr: '',
      exitCode: 0,
    },
    inspectOutput?: string
  ) {
    this.repoDigests = repoDigests;
    this.executionResult = executionResult;
    this.inspectOutput = inspectOutput;
  }

  async run(
    args: string[],
    input: string,
    options: DockerProcessOptions
  ): Promise<DockerProcessResult> {
    this.calls.push({ args, input, options });

    if (args[0] === 'image') {
      return {
        stdout:
          this.inspectOutput ??
          JSON.stringify(this.repoDigests),
        stderr: '',
        exitCode: 0,
      };
    }

    return this.executionResult;
  }
}

describe('Docker Container Executor', () => {
  it('verifies the pinned image and executes successfully', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    const result = await executor.execute(CONFIG, {
      message: 'hello',
    });

    assert.equal(result.stdout, 'container output');
    assert.equal(result.exitCode, 0);
    assert.equal(runner.calls.length, 2);

    assert.equal(runner.calls[0].args[0], 'image');
    assert.equal(runner.calls[1].args[0], 'run');
  });

  it('rejects an image digest mismatch before execution', async () => {
    const runner = new FakeDockerRunner([
      'hello-world@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    ]);

    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(CONFIG, {}),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'DIGEST_MISMATCH'
    );

    assert.equal(runner.calls.length, 1);
  });

  it('rejects a matching digest from a different repository', async () => {
    const runner = new FakeDockerRunner([
      `attacker/hello-world@${DIGEST}`,
    ]);

    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(CONFIG, {}),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'DIGEST_MISMATCH'
    );

    assert.equal(runner.calls.length, 1);
  });

  it('rejects malformed Docker image digest metadata', async () => {
    const runner = new FakeDockerRunner(
      [],
      undefined,
      '{invalid-json'
    );

    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(CONFIG, {}),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'DIGEST_MISMATCH'
    );

    assert.equal(runner.calls.length, 1);
  });

  it('rejects an invalid image reference', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(
        {
          ...CONFIG,
          image: 'hello-world:latest',
        },
        {}
      ),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'INVALID_IMAGE'
    );

    assert.equal(runner.calls.length, 0);
  });

  it('rejects input exceeding the configured byte limit', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(
        {
          ...CONFIG,
          maxInputBytes: 2,
        },
        { message: 'hello' }
      ),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'INPUT_TOO_LARGE'
    );

    assert.equal(runner.calls.length, 0);
  });

  it('rejects invalid resource limits', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    await assert.rejects(
      executor.execute(
        {
          ...CONFIG,
          cpus: 5,
        },
        {}
      ),
      (error: unknown) =>
        error instanceof ContainerExecutorError &&
        error.code === 'INVALID_CONFIG'
    );

    assert.equal(runner.calls.length, 0);
  });

  it('applies the required Docker isolation flags', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    await executor.execute(CONFIG, {
      message: 'test',
    });

    const args = runner.calls[1].args;

    assert.ok(args.includes('--network'));
    assert.ok(args.includes('none'));
    assert.ok(args.includes('--read-only'));
    assert.ok(args.includes('--cap-drop'));
    assert.ok(args.includes('ALL'));
    assert.ok(args.includes('--security-opt'));
    assert.ok(args.includes('no-new-privileges:true'));
    assert.ok(args.includes('--memory'));
    assert.ok(args.includes('128m'));
    assert.ok(args.includes('--cpus'));
    assert.ok(args.includes('0.5'));
    assert.ok(args.includes('--pids-limit'));
    assert.ok(args.includes('32'));
    assert.ok(args.includes('--user'));
    assert.ok(args.includes('65532:65532'));
    assert.ok(args.includes('--init'));
    assert.ok(args.includes('--interactive'));
  });

  it('passes serialized JSON input to the container runner', async () => {
    const runner = new FakeDockerRunner();
    const executor = new DockerContainerExecutor(runner);

    await executor.execute(CONFIG, {
      task: 'example',
      count: 3,
    });

    assert.equal(
      runner.calls[1].input,
      '{"task":"example","count":3}'
    );
  });
});
