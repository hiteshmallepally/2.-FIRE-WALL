import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dns from 'node:dns/promises';
import net from 'node:net';

export function canonicalizeArgs(args: Record<string, unknown>): string {
  const sortObj = (val: unknown): unknown => {
    if (Array.isArray(val)) return val.map(sortObj);
    if (val !== null && typeof val === 'object') {
      const sorted: Record<string, unknown> = {};
      for (const k of Object.keys(val as Record<string, unknown>).sort()) {
        sorted[k] = sortObj((val as Record<string, unknown>)[k]);
      }
      return sorted;
    }
    return val;
  };
  return JSON.stringify(sortObj(args));
}

export function hashNormalizedArgs(args: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(canonicalizeArgs(args)).digest('hex');
}

/**
 * TOCTOU-safe path validation at execution time.
 * Resolves symlinks and ensures the target stays strictly within allowedRoot.
 */
export function validateExecutionPath(
  targetPath: string,
  allowedRoot: string
): { safe: true; resolvedPath: string } | { safe: false; reason: string } {
  try {
    const rootReal = fs.realpathSync(allowedRoot);
    const candidate = path.resolve(rootReal, targetPath);

    // Check parent if file doesn't exist yet, otherwise check target itself
    const targetToCheck = fs.existsSync(candidate) ? candidate : path.dirname(candidate);
    const stat = fs.lstatSync(targetToCheck);
    if (stat.isSymbolicLink()) {
      return { safe: false, reason: 'Symlink substitution blocked at execution time' };
    }

    const realTarget = fs.realpathSync(targetToCheck);
    const rel = path.relative(rootReal, realTarget);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      return { safe: false, reason: 'Path traversal outside allowed root blocked' };
    }
    return { safe: true, resolvedPath: candidate };
  } catch (err) {
    return { safe: false, reason: `Path validation failed: ${(err as Error).message}` };
  }
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // Loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local / Cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // Multicast / Reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
    if (lower.startsWith('fe80:')) return true; // Link-local
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

/**
 * Revalidates network destination after DNS resolution to prevent DNS rebinding / SSRF.
 */
export async function validateNetworkDestination(
  urlString: string
): Promise<{ safe: true; hostname: string; resolvedIps: string[] } | { safe: false; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    return { safe: false, reason: 'Invalid URL' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { safe: false, reason: `Disallowed protocol: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname;
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return { safe: false, reason: `SSRF blocked: private/reserved IP ${hostname}` };
    }
    return { safe: true, hostname, resolvedIps: [hostname] };
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (records.length === 0) {
      return { safe: false, reason: 'DNS resolution returned no addresses' };
    }
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return { safe: false, reason: `SSRF blocked: ${hostname} resolved to private/reserved IP ${ip}` };
      }
    }
    return { safe: true, hostname, resolvedIps: ips };
  } catch (err) {
    return { safe: false, reason: `DNS lookup failed: ${(err as Error).message}` };
  }
}
