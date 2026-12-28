import { CapabilityManager } from '../../src/core/capability.ts';
import { PolicyDecisionPoint, type AgentContext } from '../../src/core/pdp.ts';
import { PolicyEnforcementPoint } from '../../src/core/pep.ts';

async function runBenchmark(iterations = 500): Promise<void> {
  const caps = new CapabilityManager('bench-secret');
  const pdp = new PolicyDecisionPoint(caps);
  const pep = new PolicyEnforcementPoint(caps);
  pep.registerTool('echo', async (args) => args);

  const agent: AgentContext = {
    agentId: 'bench-agent',
    tenantId: 'bench-tenant',
    status: 'active',
    allowedTools: ['echo'],
    policyVersion: 1,
  };

  const start = performance.now();
  for (let i = 0; i < iterations; i++) {
    const req = {
      requestId: `req-${i}`,
      tenantId: 'bench-tenant',
      agentId: 'bench-agent',
      userId: 'u1',
      toolName: 'echo',
      arguments: { i },
      policyVersion: 1,
      correlationId: `c-${i}`,
      timestamp: new Date().toISOString(),
    };
    const dec = pdp.evaluate(req, agent, []);
    await pep.execute(req, dec.capabilityToken!, () => agent);
  }
  const elapsedMs = performance.now() - start;
  console.log(
    JSON.stringify({
      iterations,
      totalMs: Number(elapsedMs.toFixed(2)),
      avgMsPerCall: Number((elapsedMs / iterations).toFixed(3)),
      throughputPerSec: Number(((iterations / elapsedMs) * 1000).toFixed(1)),
    })
  );
}

runBenchmark();
