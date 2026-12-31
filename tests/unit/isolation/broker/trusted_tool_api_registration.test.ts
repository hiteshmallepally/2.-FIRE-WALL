import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  ToolCallFirewallApp,
} from '../../../../src/api/server.ts';

import {
  TRUSTED_CONTAINER_TOOLS,
} from '../../../../src/isolation/trusted_tool_definitions.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../../../../src/isolation/types.ts';

class FakeContainerExecutor implements ContainerExecutor {
  async execute(
    _config: ContainerToolConfig,
    _input: Record<string, unknown>
  ): Promise<ContainerExecutionResult> {
    return {
      stdout: '',
      stderr: '',
      exitCode: 0,
    };
  }
}

describe('API Trusted Container Tool Registration', () => {
  it('registers all shared trusted tools with the PEP', () => {
    const app = new ToolCallFirewallApp({
      containerExecutor: new FakeContainerExecutor(),
    });

    const expectedNames = [
      'echo',
      ...TRUSTED_CONTAINER_TOOLS.map(
        (definition) => definition.toolId
      ),
    ].sort();

    assert.deepEqual(
      app.pep.getRegisteredToolNames(),
      expectedNames
    );
  });

  it('does not register unapproved container tools', () => {
    const app = new ToolCallFirewallApp({
      containerExecutor: new FakeContainerExecutor(),
    });

    const registeredNames = app.pep.getRegisteredToolNames();

    for (const definition of TRUSTED_CONTAINER_TOOLS) {
      assert.ok(registeredNames.includes(definition.toolId));
    }

    assert.equal(
      registeredNames.filter((name) => name.startsWith('container.'))
        .length,
      TRUSTED_CONTAINER_TOOLS.filter(
        (definition) => definition.toolId.startsWith('container.')
      ).length
    );
  });
});