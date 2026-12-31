import type { ContainerExecutor } from './types.ts';

import { DockerContainerExecutor } from './container_executor.ts';
import { BrokerContainerExecutor } from './broker/broker_container_executor.ts';

export type ContainerExecutorMode = 'docker' | 'broker';

export function createContainerExecutorFromEnvironment(
    env: Readonly<Record<string, string | undefined>> = process.env
): ContainerExecutor {
    const mode =
        env.TCF_CONTAINER_EXECUTOR ??
        (env.NODE_ENV === 'production' ? 'broker' : 'docker');

    if (mode === 'docker') {
        return new DockerContainerExecutor();
    }

    if (mode === 'broker') {
        const baseUrl = env.TCF_BROKER_URL;
        const secret = env.TCF_BROKER_SHARED_SECRET;

        if (!baseUrl || baseUrl.trim().length === 0) {
            throw new Error(
                'TCF_BROKER_URL must be configured in broker mode'
            );
        }

        if (!secret || secret.trim().length === 0) {
            throw new Error(
                'TCF_BROKER_SHARED_SECRET must be configured in broker mode'
            );
        }

        return new BrokerContainerExecutor({
            baseUrl,
            secret,
        });
    }

    throw new Error(
        'TCF_CONTAINER_EXECUTOR must be either docker or broker'
    );
}