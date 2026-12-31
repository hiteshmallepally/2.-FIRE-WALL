import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
    createContainerExecutorFromEnvironment,
} from '../../../src/isolation/container_executor_factory.ts';

import {
    DockerContainerExecutor,
} from '../../../src/isolation/container_executor.ts';

import {
    BrokerContainerExecutor,
} from '../../../src/isolation/broker/broker_container_executor.ts';

const SECRET = 'test-broker-secret-with-at-least-32-bytes';

describe('Container Executor Factory', () => {
    it('defaults to Docker in development', () => {
        const executor = createContainerExecutorFromEnvironment({
            NODE_ENV: 'development',
        });

        assert.ok(executor instanceof DockerContainerExecutor);
    });

    it('defaults to broker in production', () => {
        assert.throws(
            () =>
                createContainerExecutorFromEnvironment({
                    NODE_ENV: 'production',
                }),
            /TCF_BROKER_URL must be configured/
        );
    });

    it('creates the broker executor with valid configuration', () => {
        const executor = createContainerExecutorFromEnvironment({
            NODE_ENV: 'production',
            TCF_BROKER_URL: 'https://broker.example.com',
            TCF_BROKER_SHARED_SECRET: SECRET,
        });

        assert.ok(executor instanceof BrokerContainerExecutor);
    });

    it('supports explicit Docker mode', () => {
        const executor = createContainerExecutorFromEnvironment({
            NODE_ENV: 'production',
            TCF_CONTAINER_EXECUTOR: 'docker',
        });

        assert.ok(executor instanceof DockerContainerExecutor);
    });

    it('rejects broker mode without a shared secret', () => {
        assert.throws(
            () =>
                createContainerExecutorFromEnvironment({
                    TCF_CONTAINER_EXECUTOR: 'broker',
                    TCF_BROKER_URL: 'https://broker.example.com',
                }),
            /TCF_BROKER_SHARED_SECRET must be configured/
        );
    });

    it('rejects invalid executor modes', () => {
        assert.throws(
            () =>
                createContainerExecutorFromEnvironment({
                    TCF_CONTAINER_EXECUTOR: 'unknown',
                }),
            /must be either docker or broker/
        );
    });

    it('rejects an invalid broker URL', () => {
        assert.throws(
            () =>
                createContainerExecutorFromEnvironment({
                    TCF_CONTAINER_EXECUTOR: 'broker',
                    TCF_BROKER_URL: 'http://example.com',
                    TCF_BROKER_SHARED_SECRET: SECRET,
                }),
            /requires HTTPS/
        );
    });
});