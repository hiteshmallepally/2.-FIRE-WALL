
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';

import { DockerContainerExecutor } from '../../src/isolation/container_executor.ts';
import {
  DockerProcessRunner,
  DockerProcessError,
} from '../../src/isolation/docker_process_runner.ts';

const HELLO_WORLD_DIGEST =
  'sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1';

const TEST_IMAGE_DIGEST =
  'sha256:bc036a263f3245e0ff3afb4b41d25416492b0e6d631fb7e4e0e9ee6b6d40da2f';

const TEST_IMAGE = `knowledge-engine-api@${TEST_IMAGE_DIGEST}`;

function runTestContainer(
  containerName: string,
  command: string[]
): string[] {
  return [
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
    '128m',
    '--cpus',
    '0.5',
    '--pids-limit',
    '32',
    '--user',
    '65532:65532',
    TEST_IMAGE,
    ...command,
  ];
}

function assertContainerRemoved(containerName: string): void {
  const result = spawnSync(
    'docker',
    ['container', 'inspect', containerName],
    {
      encoding: 'utf8',
      timeout: 10_000,
      windowsHide: true,
    }
  );

  assert.notEqual(
    result.status,
    0,
    `Container ${containerName} should have been removed`
  );
}

describe('Docker Container Executor Integration', () => {
  it(
    'executes a pinned image with isolation and returns its output',
    {
      skip: process.env.RUN_DOCKER_INTEGRATION !== '1',
      timeout: 30_000,
    },
    async () => {
      const executor = new DockerContainerExecutor();

      const result = await executor.execute(
        {
          image: `hello-world@${HELLO_WORLD_DIGEST}`,
          expectedDigest: HELLO_WORLD_DIGEST,
          timeoutMs: 15_000,
          maxInputBytes: 1024,
          maxOutputBytes: 16 * 1024,
          cpus: 0.5,
          memoryLimitMb: 128,
          pidsLimit: 32,
        },
        {
          test: 'firewall-phase-14',
        }
      );

      assert.equal(result.exitCode, 0);
      assert.match(result.stdout, /Hello from Docker!/);
    }
  );

  it(
    'terminates a real Docker container when execution times out',
    {
      skip: process.env.RUN_DOCKER_INTEGRATION !== '1',
      timeout: 45_000,
    },
    async () => {
      const runner = new DockerProcessRunner();
      const containerName = `firewall-timeout-${randomUUID()}`;

      await assert.rejects(
        runner.run(
          runTestContainer(containerName, [
            'python',
            '-c',
            'import time; time.sleep(30)',
          ]),
          '',
          {
            timeoutMs: 5_000,
            maxOutputBytes: 4096,
            containerName,
          }
        ),
        (error: unknown) => {
          assert.ok(error instanceof DockerProcessError);
          assert.equal(error.code, 'TIMEOUT');
          return true;
        }
      );

      assertContainerRemoved(containerName);
    }
  );

  it(
    'terminates a real Docker container when output exceeds the limit',
    {
      skip: process.env.RUN_DOCKER_INTEGRATION !== '1',
      timeout: 45_000,
    },
    async () => {
      const runner = new DockerProcessRunner();
      const containerName = `firewall-output-${randomUUID()}`;

      await assert.rejects(
        runner.run(
          runTestContainer(containerName, [
            'python',
            '-c',
            "import sys; sys.stdout.write('x' * 65536); sys.stdout.flush()",
          ]),
          '',
          {
            timeoutMs: 15_000,
            maxOutputBytes: 4096,
            containerName,
          }
        ),
        (error: unknown) => {
          assert.ok(error instanceof DockerProcessError);
          assert.equal(error.code, 'OUTPUT_LIMIT');
          return true;
        }
      );

      assertContainerRemoved(containerName);
    }
  );
});
