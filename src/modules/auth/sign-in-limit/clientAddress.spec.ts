import { addressBucket, clientAddress, resolveClientIpHeader } from './clientAddress';

const viaProxy = (headers: Record<string, string | string[]>, remoteAddress = '127.0.0.1') => ({
  socket: { remoteAddress },
  headers,
});

describe('clientAddress', () => {
  it('believes the header when the request came through the proxy on this host', () => {
    expect(clientAddress(viaProxy({ 'cf-connecting-ip': '198.51.100.7' }), 'cf-connecting-ip')).toBe('198.51.100.7');
    expect(clientAddress(viaProxy({ 'cf-connecting-ip': ' 2001:db8::1 ' }, '::1'), 'cf-connecting-ip')).toBe(
      '2001:db8::1',
    );
    expect(
      clientAddress(viaProxy({ 'cf-connecting-ip': '198.51.100.7' }, '::ffff:127.0.0.1'), 'cf-connecting-ip'),
    ).toBe('198.51.100.7');
  });

  it('ignores the header on a request that came straight to the port', () => {
    expect(clientAddress(viaProxy({ 'cf-connecting-ip': '198.51.100.7' }, '203.0.113.9'), 'cf-connecting-ip')).toBe(
      '203.0.113.9',
    );
  });

  it('ignores a value that is not one IP address', () => {
    for (const value of ['', 'not-an-address', '198.51.100.7, 203.0.113.9', '198.51.100.7:443']) {
      expect(clientAddress(viaProxy({ 'cf-connecting-ip': value }), 'cf-connecting-ip')).toBe('127.0.0.1');
    }
  });

  it('believes only the header it was told to', () => {
    const request = viaProxy({ 'x-forwarded-for': '198.51.100.7', 'x-real-ip': '203.0.113.9' });
    expect(clientAddress(request, 'cf-connecting-ip')).toBe('127.0.0.1');
    expect(clientAddress(request, 'x-real-ip')).toBe('203.0.113.9');
    expect(clientAddress(request, undefined)).toBe('127.0.0.1');
  });

  it('has an answer when nothing is known', () => {
    expect(clientAddress(undefined, 'cf-connecting-ip')).toBe('unknown');
    expect(clientAddress({ headers: {} }, 'cf-connecting-ip')).toBe('unknown');
  });
});

describe('resolveClientIpHeader', () => {
  it('is CF-Connecting-IP unless told otherwise', () => {
    expect(resolveClientIpHeader(undefined)).toBe('cf-connecting-ip');
    expect(resolveClientIpHeader('  ')).toBe('cf-connecting-ip');
  });

  it('takes another header name, or none', () => {
    expect(resolveClientIpHeader(' X-Real-IP ')).toBe('x-real-ip');
    expect(resolveClientIpHeader('none')).toBeUndefined();
    expect(resolveClientIpHeader('NONE')).toBeUndefined();
  });

  it('refuses a value that is not a header name', () => {
    expect(() => resolveClientIpHeader('x real ip')).toThrow(/invalid CLIENT_IP_HEADER/);
  });
});

describe('addressBucket', () => {
  it('counts an IPv4 address as itself', () => {
    expect(addressBucket('198.51.100.7')).toBe('198.51.100.7');
  });

  it('counts every address of one IPv6 /64 as the same', () => {
    const bucket = addressBucket('2001:db8:12:3400::1');
    expect(bucket).toBe('2001:db8:12:3400::/64');
    expect(addressBucket('2001:0db8:0012:3400:ffff:ffff:ffff:ffff')).toBe(bucket);
    expect(addressBucket('2001:db8:12:3400:1:2:3:4%eth0')).toBe(bucket);
    expect(addressBucket('2001:db8:12:3401::1')).not.toBe(bucket);
  });

  it('reads short forms correctly', () => {
    expect(addressBucket('::1')).toBe('0:0:0:0::/64');
    expect(addressBucket('2001:db8::')).toBe('2001:db8:0:0::/64');
    expect(addressBucket('fe80::1:2:3:4')).toBe('fe80:0:0:0::/64');
  });

  it('counts an IPv4 address written as IPv6 as the IPv4 address', () => {
    expect(addressBucket('::ffff:198.51.100.7')).toBe('198.51.100.7');
    expect(addressBucket('::ffff:c633:6407')).toBe('198.51.100.7');
  });

  it('leaves anything that is not an address alone', () => {
    expect(addressBucket('unknown')).toBe('unknown');
  });
});
