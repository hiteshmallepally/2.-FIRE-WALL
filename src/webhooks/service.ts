import crypto from 'node:crypto';
import { redactSensitive } from '../observability/logger.ts';
import { validateNetworkDestination } from '../core/toctou.ts';

export interface WebhookSubscription {
  id: string;
  tenantId: string;
  url: string;
  events: string[];
  secret: string;
  enabled: boolean;
  createdAt: string;
}

export interface WebhookDelivery {
  deliveryId: string;
  subscriptionId: string;
  event: string;
  status: 'DELIVERED' | 'FAILED' | 'DLQ';
  attempts: number;
  signature: string;
  timestamp: number;
}

export class WebhookService {
  private readonly subscriptions = new Map<string, WebhookSubscription>();
  private readonly deliveries: WebhookDelivery[] = [];

  register(tenantId: string, url: string, events: string[]): Omit<WebhookSubscription, 'secret'> & { secret: string } {
    const sub: WebhookSubscription = {
      id: crypto.randomUUID(),
      tenantId,
      url,
      events,
      secret: crypto.randomBytes(32).toString('hex'),
      enabled: true,
      createdAt: new Date().toISOString(),
    };
    this.subscriptions.set(sub.id, sub);
    return sub;
  }

  signPayload(secret: string, timestamp: number, payloadJson: string): string {
    return crypto.createHmac('sha256', secret).update(`${timestamp}.${payloadJson}`).digest('hex');
  }

  verifySignature(secret: string, timestamp: number, payloadJson: string, signature: string, maxSkewSec = 300): boolean {
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > maxSkewSec) return false;
    const expected = this.signPayload(secret, timestamp, payloadJson);
    const a = Buffer.from(expected);
    const b = Buffer.from(signature);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  dispatch(tenantId: string, event: string, rawPayload: Record<string, unknown>): WebhookDelivery[] {
    const safePayload = JSON.stringify(redactSensitive(rawPayload));
    const timestamp = Math.floor(Date.now() / 1000);
    const results: WebhookDelivery[] = [];

    for (const sub of this.subscriptions.values()) {
      if (sub.tenantId !== tenantId || !sub.enabled) continue;
      if (!sub.events.includes(event) && !sub.events.includes('*')) continue;
      const signature = this.signPayload(sub.secret, timestamp, safePayload);
      const delivery: WebhookDelivery = {
        deliveryId: crypto.randomUUID(),
        subscriptionId: sub.id,
        event,
        status: 'QUEUED' as 'DELIVERED' | 'FAILED' | 'DLQ',
        attempts: 0,
        signature,
        timestamp,
      };
      this.deliveries.push(delivery);
      results.push(delivery);
    }
    return results;
  }

  async dispatchAsync(tenantId: string, event: string, rawPayload: Record<string, unknown>): Promise<WebhookDelivery[]> {
    const safePayload = JSON.stringify(redactSensitive(rawPayload));
    const timestamp = Math.floor(Date.now() / 1000);
    const results: WebhookDelivery[] = [];

    for (const sub of this.subscriptions.values()) {
      if (sub.tenantId !== tenantId || !sub.enabled) continue;
      if (!sub.events.includes(event) && !sub.events.includes('*')) continue;
      const signature = this.signPayload(sub.secret, timestamp, safePayload);
      let status: 'DELIVERED' | 'FAILED' | 'DLQ' = 'FAILED';
      const netCheck = await validateNetworkDestination(sub.url);
      if (!netCheck.safe) {
        status = 'DLQ';
      } else {
        try {
          const resp = await fetch(sub.url, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'x-tcf-signature': signature,
              'x-tcf-timestamp': String(timestamp),
            },
            body: safePayload,
            redirect: 'error',
            signal: AbortSignal.timeout(5000),
          });
          status = resp.ok ? 'DELIVERED' : 'DLQ';
        } catch {
          status = 'DLQ';
        }
      }
      const delivery: WebhookDelivery = {
        deliveryId: crypto.randomUUID(),
        subscriptionId: sub.id,
        event,
        status,
        attempts: 1,
        signature,
        timestamp,
      };
      this.deliveries.push(delivery);
      results.push(delivery);
    }
    return results;
  }
}
