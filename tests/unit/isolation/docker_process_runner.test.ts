
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import type { ChildProcess } from 'node:child_process';

import {
  DockerProcessRunner,
  DockerProcessError,
} from '../../../src/isolation/docker_process_runner.ts';

function createFakeChild(kill: () => boolean = () => true) {
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const stdin = new PassThrough();

  const child = Object.assign(new EventEmitter(), {
    stdin,
    stdout,
    stderr,
    kill,
    pid: 12345,
    exitCode: null,
    signalCode: null,
    killed: false,
    connected: false,
  }) as unknown as ChildProcess;

  return { child, stdout, stderr, stdin };
}

describe('Docker Process Runner', () => {
  it('rejects invalid timeout values', async () => {
    const runner = new DockerProcessRunner();

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 0,
        maxOutputBytes: 1024,
      }),
      /Invalid process timeout/
    );
  });

  it('rejects invalid output limits', async () => {
    const runner = new DockerProcessRunner();

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 0,
      }),
      /Invalid output limit/
    );
  });

  it('rejects an invalid container name before execution', async () => {
    const runner = new DockerProcessRunner();

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'invalid;name',
      }),
      {
        name: 'DockerProcessError',
        code: 'CLEANUP_FAILED',
      }
    );
  });

  it('captures successful stdout and stderr', async () => {
    const fake = createFakeChild();

    const fakeSpawn = (() => {
      setImmediate(() => {
        fake.stdout.write('hello');
        fake.stderr.write('warning');
        fake.child.emit('close', 0, null);
      });

      return fake.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    const result = await runner.run(
      ['version'],
      '',
      {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
      }
    );

    assert.equal(result.stdout, 'hello');
    assert.equal(result.stderr, 'warning');
    assert.equal(result.exitCode, 0);
  });

  it('rejects a non-zero process exit code', async () => {
    const fake = createFakeChild();

    const fakeSpawn = (() => {
      setImmediate(() => {
        fake.stderr.write('Docker failed');
        fake.child.emit('close', 1, null);
      });

      return fake.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'NON_ZERO_EXIT');
        return true;
      }
    );
  });

  it('rejects when the output limit is exceeded', async () => {
    const fake = createFakeChild();

    const fakeSpawn = (() => {
      setImmediate(() => {
        fake.stdout.write('This output is too large');
      });

      return fake.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 5,
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'OUTPUT_LIMIT');
        return true;
      }
    );
  });

  it('rejects when execution times out', async () => {
    const fake = createFakeChild();

    const fakeSpawn = (() => {
      return fake.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 30,
        maxOutputBytes: 1024,
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'TIMEOUT');
        return true;
      }
    );
  });

  it('rejects when the Docker process cannot start', async () => {
    const fake = createFakeChild();

    const fakeSpawn = (() => {
      setImmediate(() => {
        fake.child.emit('error', new Error('Docker not found'));
      });

      return fake.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'PROCESS_ERROR');
        return true;
      }
    );
  });

  it('cleans up a container after successful execution', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 0, null);
        });

        return execution.child;
      }

      setImmediate(() => {
        cleanup.child.emit('close', 0, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    const result = await runner.run([], '', {
      timeoutMs: 1000,
      maxOutputBytes: 1024,
      containerName: 'test-container',
    });

    assert.equal(result.exitCode, 0);
    assert.equal(spawnCount, 2);
  });

  it('accepts a container that was already removed', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 0, null);
        });

        return execution.child;
      }

      setImmediate(() => {
        cleanup.stderr.write(
          'Error response from daemon: No such container: test-container'
        );
        cleanup.child.emit('close', 1, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    const result = await runner.run([], '', {
      timeoutMs: 1000,
      maxOutputBytes: 1024,
      containerName: 'test-container',
    });

    assert.equal(result.exitCode, 0);
    assert.equal(spawnCount, 2);
  });

  it('rejects a genuine container cleanup failure', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 0, null);
        });

        return execution.child;
      }

      setImmediate(() => {
        cleanup.stderr.write('Permission denied');
        cleanup.child.emit('close', 1, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'CLEANUP_FAILED');
        assert.match(error.message, /Permission denied/);
        return true;
      }
    );
  });

  it('rejects when container cleanup times out', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 0, null);
        });

        return execution.child;
      }

      // Deliberately never emit close for the cleanup process.
      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner(
      'fake-docker',
      fakeSpawn,
      20
    );

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'CLEANUP_FAILED');
        assert.match(error.message, /cleanup timed out/i);
        return true;
      }
    );

    assert.equal(spawnCount, 2);
  });

  it('attempts cleanup after execution failure', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.stderr.write('Execution failed');
          execution.child.emit('close', 1, null);
        });

        return execution.child;
      }

      setImmediate(() => {
        cleanup.child.emit('close', 0, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) => {
        assert.ok(error instanceof DockerProcessError);
        assert.equal(error.code, 'NON_ZERO_EXIT');
        return true;
      }
    );

    assert.equal(spawnCount, 2);
  });

  it('attempts container cleanup when execution process kill throws', async () => {
    const execution = createFakeChild(() => {
      throw new Error('Execution kill failed');
    });
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 1, null);
        });

        return execution.child;
      }

      setImmediate(() => {
        cleanup.child.emit('close', 0, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) =>
        error instanceof DockerProcessError &&
        error.code === 'NON_ZERO_EXIT'
    );

    assert.equal(spawnCount, 2);
  });

  it('cleans up the container after timeout even when execution kill throws', async () => {
    const execution = createFakeChild(() => {
      throw new Error('Execution kill failed');
    });
    const cleanup = createFakeChild();

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        return execution.child;
      }

      setImmediate(() => {
        cleanup.child.emit('close', 0, null);
      });

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner('fake-docker', fakeSpawn);

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 30,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) =>
        error instanceof DockerProcessError &&
        error.code === 'TIMEOUT'
    );

    assert.equal(spawnCount, 2);
  });

  it('settles cleanup when cleanup process kill throws', async () => {
    const execution = createFakeChild();
    const cleanup = createFakeChild(() => {
      throw new Error('Cleanup kill failed');
    });

    let spawnCount = 0;

    const fakeSpawn = (() => {
      spawnCount++;

      if (spawnCount === 1) {
        setImmediate(() => {
          execution.child.emit('close', 0, null);
        });

        return execution.child;
      }

      return cleanup.child;
    }) as unknown as typeof import('node:child_process').spawn;

    const runner = new DockerProcessRunner(
      'fake-docker',
      fakeSpawn,
      20
    );

    await assert.rejects(
      runner.run([], '', {
        timeoutMs: 1000,
        maxOutputBytes: 1024,
        containerName: 'test-container',
      }),
      (error: unknown) =>
        error instanceof DockerProcessError &&
        error.code === 'CLEANUP_FAILED' &&
        /cleanup timed out/i.test(error.message)
    );

    assert.equal(spawnCount, 2);
  });
});
