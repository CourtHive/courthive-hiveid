import { isIP } from 'node:net';

/**
 * The client address a sign-in limit counts against.
 *
 * Behind a reverse proxy every request's socket address is the proxy's, so a limit keyed on it is one
 * limit shared by every client. A proxy says who the client is in a header, and a client can send any
 * header, so the header is believed only when all of these hold:
 *
 * - the socket's own peer is loopback: the request came through the proxy on this host, not straight
 *   to this service's port;
 * - the value is a single IP address.
 *
 * Anything else counts against the socket address. The header is `CF-Connecting-IP` unless
 * `CLIENT_IP_HEADER` names another one, the same rule competition-factory-server applies to its own
 * limits. That default is only safe where the proxy's upstream is Cloudflare alone: a proxy that passes
 * a client's own `CF-Connecting-IP` through lets the client choose its address. Such a deployment names
 * a header its proxy overwrites (`CLIENT_IP_HEADER=x-real-ip`), or `none` to believe no header.
 */

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const DEFAULT_HEADER = 'cf-connecting-ip';

export interface RequestLike {
  socket?: { remoteAddress?: string };
  ip?: string;
  headers?: Record<string, string | string[] | undefined>;
}

/** The `CLIENT_IP_HEADER` setting: a lower-case header name, or undefined for `none`. Unset means the default. */
export function resolveClientIpHeader(value: string | undefined): string | undefined {
  const name = value?.trim().toLowerCase();
  if (!name) return DEFAULT_HEADER;
  if (name === 'none') return undefined;
  if (!/^[a-z0-9-]+$/.test(name)) {
    throw new Error(`courthive-hiveid: invalid CLIENT_IP_HEADER '${value}' (a header name, or 'none')`);
  }
  return name;
}

export function clientAddress(req: RequestLike | undefined, trustedHeader: string | undefined): string {
  const peer = req?.socket?.remoteAddress || req?.ip || 'unknown';
  if (!trustedHeader || !LOOPBACK.has(peer)) return peer;
  const raw = req?.headers?.[trustedHeader];
  const value = (Array.isArray(raw) ? raw[0] : raw)?.trim();
  return value && isIP(value) ? value : peer;
}

/**
 * What an address counts as. An IPv4 address counts as itself. An IPv6 address counts as its /64: one
 * subscriber is routinely given a whole /64, so counting each of its addresses apart would give one
 * client as many allowances as it cared to take. An IPv4 address written as IPv6 counts as the IPv4 one.
 */
export function addressBucket(address: string): string {
  if (isIP(address) !== 6) return address;
  const groups = expandIpv6(address);
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    return [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join('.');
  }
  return (
    groups
      .slice(0, 4)
      .map((group) => group.toString(16))
      .join(':') + '::/64'
  );
}

/** The eight 16-bit groups of a valid IPv6 address. */
function expandIpv6(address: string): number[] {
  const [head, tail] = address.split('%')[0].split('::');
  const parse = (part: string | undefined): number[] =>
    (part ? part.split(':') : []).flatMap((group) => {
      if (!group.includes('.')) return [parseInt(group, 16)];
      const [a, b, c, d] = group.split('.').map(Number);
      return [(a << 8) | b, (c << 8) | d];
    });
  const left = parse(head);
  const right = parse(tail);
  return [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
}
