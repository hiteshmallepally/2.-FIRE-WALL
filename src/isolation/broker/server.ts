
import { pathToFileURL } from 'node:url';

import {
    createPgPool,
    runMigrations,
} from '../../db/postgres.ts';

import { PostgresNonceReplayStore } from './postgres_nonce_replay_store.ts';
import { BrokerToolRegistry } from './registry.ts';
import { TRUSTED_CONTAINER_TOOLS } from '../trusted_tool_definitions.ts';
import { BrokerExecutionService } from './execution_service.ts';
import { createBrokerHttpServer } from './http_server.ts';
import { DockerContainerExecutor } from '../container_executor.ts';

function requiredEnvironmentVariable(name: string): string {
    const value = process.env[name];

    if (!value || value.trim().length === 0) {
        throw new Error(`${name} must be configured`);
    }

    return value;
}

async function startBroker(): Promise<void> {
    const secret = requiredEnvironmentVariable(
        'TCF_BROKER_SHARED_SECRET'
    );

    if (Buffer.byteLength(secret, 'utf8') < 32) {
        throw new Error(
            'TCF_BROKER_SHARED_SECRET must contain at least 32 bytes'
        );
    }

    const host = process.env.TCF_BROKER_HOST ?? '127.0.0.1';
    const port = Number(process.env.TCF_BROKER_PORT ?? 8081);

    if (
        !Number.isSafeInteger(port) ||
        port < 1 ||
        port > 65535
    ) {
        throw new Error('Invalid TCF_BROKER_PORT');
    }

    const pool = createPgPool();

    let server: ReturnType<typeof createBrokerHttpServer> | undefined;

    try {
        await runMigrations(pool);

        const replayStore = new PostgresNonceReplayStore(pool);

        // Only explicitly registered trusted tools can execute.
        // No placeholder image or unverified tool is registered.
        const registry = new BrokerToolRegistry();
        // Register the same trusted tools used by the API.
        for (const definition of TRUSTED_CONTAINER_TOOLS) {
            registry.register(
                definition.toolId,
                definition.config
            );
        }

        const executor = new DockerContainerExecutor();

        const executionService = new BrokerExecutionService(
            registry,
            executor
        );

        server = createBrokerHttpServer({
            secret,
            replayStore,
            executionService,
        });

        await new Promise<void>((resolve, reject) => {
            server!.once('error', reject);

            server!.listen(port, host, () => {
                server!.removeListener('error', reject);
                resolve();
            });
        });

        process.stdout.write(
            JSON.stringify({
                level: 'info',
                event: 'broker.started',
                host,
                port,
                registeredTools: registry.size,
            }) + '\n'
        );

        let shuttingDown = false;

        const shutdown = async () => {
            if (shuttingDown) return;
            shuttingDown = true;

            try {
                await new Promise<void>((resolve, reject) => {
                    server!.close((error) => {
                        if (error) reject(error);
                        else resolve();
                    });
                });

                await pool.end();

                process.stdout.write(
                    JSON.stringify({
                        level: 'info',
                        event: 'broker.stopped',
                    }) + '\n'
                );

                process.exit(0);
            } catch {
                process.stderr.write(
                    JSON.stringify({
                        level: 'error',
                        event: 'broker.shutdown_failed',
                    }) + '\n'
                );

                process.exit(1);
            }
        };

        process.on('SIGTERM', shutdown);
        process.on('SIGINT', shutdown);
    } catch (error) {
        if (server?.listening) {
            await new Promise<void>((resolve) => {
                server!.close(() => resolve());
            });
        }

        await pool.end().catch(() => { });

        throw error;
    }
}

if (
    process.argv[1] &&
    import.meta.url === pathToFileURL(process.argv[1]).href
) {
    startBroker().catch(() => {
        process.stderr.write(
            JSON.stringify({
                level: 'error',
                event: 'broker.startup_failed',
                message: 'Broker startup failed. Check configuration and service logs.',
            }) + '\n'
        );

        process.exitCode = 1;
    });
}
