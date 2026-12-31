
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerRegistryError,
  BrokerToolRegistry,
} from '../../../../src/isolation/broker/registry.ts';

import type {
  ContainerToolConfig,
} from '../../../../src/isolation/types.ts';

const DIGEST = `sha256:${'a'.repeat(64)}`;

const VALID_CONFIG: ContainerToolConfig = {
  image: `example/tool@${DIGEST}`,
  expectedDigest: DIGEST,
  timeoutMs: 5000,
  maxInputBytes: 64 * 1024,
  maxOutputBytes: 128 * 1024,
  cpus: 0.5,
  memoryLimitMb: 256,
  pidsLimit: 32,
};

describe('Broker Tool Registry', () => {
  it('registers and retrieves a trusted tool', () => {
    const registry = new BrokerToolRegistry();

    registry.register('document.parser', VALID_CONFIG);

    const definition = registry.get('document.parser');

    assert.equal(definition.toolId, 'document.parser');
    assert.equal(
      definition.config.image,
      VALID_CONFIG.image
    );
    assert.equal(registry.size, 1);
  });

  it('rejects unknown tools', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.get('unknown.tool'),
      (error: unknown) =>
        error instanceof BrokerRegistryError &&
        error.code === 'TOOL_NOT_FOUND'
    );
  });

  it('rejects duplicate registrations', () => {
    const registry = new BrokerToolRegistry();

    registry.register('document.parser', VALID_CONFIG);

    assert.throws(
      () => registry.register('document.parser', VALID_CONFIG),
      /already registered/
    );
  });

  it('rejects invalid tool IDs', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('../invalid', VALID_CONFIG),
      /Invalid broker tool ID/
    );
  });

  it('rejects mutable image tags without a digest', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('document.parser', {
        ...VALID_CONFIG,
        image: 'example/tool:latest',
      }),
      /immutable SHA-256 digest/
    );
  });

  it('rejects image and expected digest mismatches', () => {
    const registry = new BrokerToolRegistry();

    const differentDigest = `sha256:${'b'.repeat(64)}`;

    assert.throws(
      () => registry.register('document.parser', {
        ...VALID_CONFIG,
        expectedDigest: differentDigest,
      }),
      /does not match expected digest/
    );
  });

  it('rejects excessive execution time', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('document.parser', {
        ...VALID_CONFIG,
        timeoutMs: 120_001,
      }),
      /limits are invalid/
    );
  });

  it('rejects excessive input size', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('document.parser', {
        ...VALID_CONFIG,
        maxInputBytes: 300 * 1024,
      }),
      /limits are invalid/
    );
  });

  it('rejects excessive output size', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('document.parser', {
        ...VALID_CONFIG,
        maxOutputBytes: 2 * 1024 * 1024,
      }),
      /limits are invalid/
    );
  });

  it('rejects invalid CPU, memory, and PID limits', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register('tool.cpu', {
        ...VALID_CONFIG,
        cpus: 5,
      }),
      /limits are invalid/
    );

    assert.throws(
      () => registry.register('tool.memory', {
        ...VALID_CONFIG,
        memoryLimitMb: 16,
      }),
      /limits are invalid/
    );

    assert.throws(
      () => registry.register('tool.pids', {
        ...VALID_CONFIG,
        pidsLimit: 300,
      }),
      /limits are invalid/
    );
  });

  it('does not retain caller mutations', () => {
    const registry = new BrokerToolRegistry();

    const mutableConfig = {
      ...VALID_CONFIG,
    };

    registry.register('document.parser', mutableConfig);

    mutableConfig.image = 'attacker/changed:latest';
    mutableConfig.memoryLimitMb = 4096;

    const registered = registry.get('document.parser');

    assert.equal(registered.config.image, VALID_CONFIG.image);
    assert.equal(registered.config.memoryLimitMb, 256);
  });

  it('freezes registered definitions and configurations', () => {
    const registry = new BrokerToolRegistry();

    registry.register('document.parser', VALID_CONFIG);

    const definition = registry.get('document.parser');

    assert.equal(Object.isFrozen(definition), true);
    assert.equal(Object.isFrozen(definition.config), true);
  });

  it('returns sorted registered tool IDs', () => {
    const registry = new BrokerToolRegistry();

    registry.register('zeta.tool', VALID_CONFIG);
    registry.register('alpha.tool', VALID_CONFIG);
    registry.register('beta.tool', VALID_CONFIG);

    assert.deepEqual(
      registry.listToolIds(),
      ['alpha.tool', 'beta.tool', 'zeta.tool']
    );
  });

  it('reports whether a tool exists', () => {
    const registry = new BrokerToolRegistry();

    assert.equal(registry.has('document.parser'), false);

    registry.register('document.parser', VALID_CONFIG);

    assert.equal(registry.has('document.parser'), true);
  });

  it('rejects configurations containing unknown fields', () => {
    const registry = new BrokerToolRegistry();

    assert.throws(
      () => registry.register(
        'document.parser',
        {
          ...VALID_CONFIG,
          privileged: true,
        } as ContainerToolConfig
      ),
      /missing or unknown fields/
    );
  });
});
