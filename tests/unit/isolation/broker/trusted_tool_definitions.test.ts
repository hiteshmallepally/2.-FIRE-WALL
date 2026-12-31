import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  TRUSTED_CONTAINER_TOOLS,
} from '../../../../src/isolation/trusted_tool_definitions.ts';

import {
  BrokerToolRegistry,
} from '../../../../src/isolation/broker/registry.ts';

describe('Shared Trusted Tool Definitions', () => {
  it('exports a frozen trusted tool collection', () => {
    assert.equal(Object.isFrozen(TRUSTED_CONTAINER_TOOLS), true);
  });

  it('contains no duplicate tool IDs', () => {
    const ids = TRUSTED_CONTAINER_TOOLS.map(
      (definition) => definition.toolId
    );

    assert.equal(new Set(ids).size, ids.length);
  });

  it('registers every shared definition in the broker registry', () => {
    const registry = new BrokerToolRegistry();

    for (const definition of TRUSTED_CONTAINER_TOOLS) {
      registry.register(
        definition.toolId,
        definition.config
      );
    }

    assert.deepEqual(
      registry.listToolIds(),
      TRUSTED_CONTAINER_TOOLS
        .map((definition) => definition.toolId)
        .sort()
    );
  });

  it('keeps the registry empty when no tools are approved', () => {
    const registry = new BrokerToolRegistry();

    for (const definition of TRUSTED_CONTAINER_TOOLS) {
      registry.register(
        definition.toolId,
        definition.config
      );
    }

    assert.equal(registry.size, 0);
  });

  it('rejects mutation of the shared tool collection', () => {
    assert.throws(
      () => {
        (TRUSTED_CONTAINER_TOOLS as unknown as unknown[]).push({});
      },
      TypeError
    );
  });
});