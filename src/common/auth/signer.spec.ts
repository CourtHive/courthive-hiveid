import { JwtService } from '@nestjs/jwt';
import { generateKeyPairSync } from 'crypto';

import { isAsymmetricSigningEnabled, resetSigningKeyCacheForTests, signJwt } from './signJwt';
import { getJwks, resetKeyCacheForTests } from './jwtKeys';
import { verifyJwt } from './verifyJwt';

// Throwaway keypairs generated per run — never the ecosystem's real keypair.
// Proves the signer mints tokens with the method its key calls for, that the
// verifier accepts them, and that the downgrade/fail-closed guards hold.
function keypair(namedCurve: string) {
  const pair = generateKeyPairSync('ec', { namedCurve });
  return {
    privateKey: pair.privateKey,
    privatePem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    publicPem: pair.publicKey.export({ type: 'spki', format: 'pem' }) as string,
  };
}

const KID = 'es256-test-kid';
const P256 = keypair('P-256');
const P384 = keypair('P-384');
const P521 = keypair('P-521');
const PRIVATE_PEM = P256.privatePem;
const PUBLIC_PEM = P256.publicPem;

function headerOf(token: string): { alg?: string; kid?: string } {
  return JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString('utf8'));
}

/** The same token with one header field changed. The signature is left as it was. */
function withHeader(token: string, change: Record<string, unknown>): string {
  const [, body, signature] = token.split('.');
  const header = Buffer.from(JSON.stringify({ ...headerOf(token), ...change })).toString('base64url');
  return `${header}.${body}.${signature}`;
}

describe('signer infrastructure (ES256)', () => {
  const jwt = new JwtService({ secret: 'test-hs-secret' });
  const savedEnv = { ...process.env };

  beforeEach(() => {
    process.env.JWT_PRIVATE_KEY = PRIVATE_PEM;
    process.env.JWT_PUBLIC_KEY = PUBLIC_PEM;
    process.env.JWT_KID = KID;
    process.env.JWT_SIGN_ES256 = 'true';
    delete process.env.JWT_ACCEPT_HS256;
    delete process.env.JWT_PUBLIC_KEY_PREVIOUS;
    delete process.env.JWT_KID_PREVIOUS;
    resetSigningKeyCacheForTests();
    resetKeyCacheForTests();
  });

  afterAll(() => {
    process.env = savedEnv;
    resetSigningKeyCacheForTests();
    resetKeyCacheForTests();
  });

  it('signs ES256 (kid header) and verifies round-trip', async () => {
    expect(isAsymmetricSigningEnabled()).toBe(true);
    const token = await signJwt(jwt, { sub: 'u1' });
    expect(headerOf(token)).toMatchObject({ alg: 'ES256', kid: KID });
    const payload = await verifyJwt<{ sub: string }>(jwt, token);
    expect(payload.sub).toBe('u1');
  });

  it('publishes the public key via JWKS without private material', () => {
    const jwks = getJwks();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kid: KID, alg: 'ES256', use: 'sig', kty: 'EC' });
    expect(jwks.keys[0]).not.toHaveProperty('d');
  });

  it('fails closed when no verify key matches the kid', async () => {
    const token = await signJwt(jwt, { sub: 'u1' });
    delete process.env.JWT_PUBLIC_KEY;
    resetKeyCacheForTests();
    await expect(verifyJwt(jwt, token)).rejects.toThrow('Unknown token signing key');
  });

  it('rejects alg:none (downgrade guard)', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const body = Buffer.from(JSON.stringify({ sub: 'u1' })).toString('base64url');
    await expect(verifyJwt(jwt, `${header}.${body}.`)).rejects.toThrow('Unsigned');
  });

  it('dual-accepts HS256, and rejects it when JWT_ACCEPT_HS256=false', async () => {
    delete process.env.JWT_SIGN_ES256; // fall back to HS256 signing (instance secret)
    resetSigningKeyCacheForTests();
    const token = await signJwt(jwt, { sub: 'u1' });
    expect(headerOf(token).alg).toBe('HS256');
    await expect(verifyJwt<{ sub: string }>(jwt, token)).resolves.toMatchObject({ sub: 'u1' });

    process.env.JWT_ACCEPT_HS256 = 'false';
    await expect(verifyJwt(jwt, token)).rejects.toThrow('no longer accepted');
  });
});

describe('the signing method follows the key', () => {
  const jwt = new JwtService({ secret: 'test-hs-secret' });
  const savedEnv = { ...process.env };

  function configure(current: { privatePem: string; publicPem: string }, kid: string) {
    process.env.JWT_PRIVATE_KEY = current.privatePem;
    process.env.JWT_PUBLIC_KEY = current.publicPem;
    process.env.JWT_KID = kid;
    resetSigningKeyCacheForTests();
    resetKeyCacheForTests();
  }

  beforeEach(() => {
    process.env.JWT_SIGN_ES256 = 'true';
    delete process.env.JWT_ACCEPT_HS256;
    delete process.env.JWT_PUBLIC_KEY_PREVIOUS;
    delete process.env.JWT_KID_PREVIOUS;
    configure(P384, 'p384-kid');
  });

  afterAll(() => {
    process.env = savedEnv;
    resetSigningKeyCacheForTests();
    resetKeyCacheForTests();
  });

  it('a P-384 key signs ES384, verifies, and is published as ES384', async () => {
    const token = await signJwt(jwt, { sub: 'u1' });
    expect(headerOf(token)).toMatchObject({ alg: 'ES384', kid: 'p384-kid' });
    await expect(verifyJwt<{ sub: string }>(jwt, token)).resolves.toMatchObject({ sub: 'u1' });

    const jwks = getJwks();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kid: 'p384-kid', alg: 'ES384', use: 'sig', kty: 'EC', crv: 'P-384' });
    expect(jwks.keys[0]).not.toHaveProperty('d');
  });

  it('during a rotation, tokens of the previous P-256 key and the current P-384 key both verify', async () => {
    configure(P256, 'old-kid');
    const older = await signJwt(jwt, { sub: 'before' });
    expect(headerOf(older)).toMatchObject({ alg: 'ES256', kid: 'old-kid' });

    process.env.JWT_PUBLIC_KEY_PREVIOUS = P256.publicPem;
    process.env.JWT_KID_PREVIOUS = 'old-kid';
    configure(P384, 'p384-kid');
    const newer = await signJwt(jwt, { sub: 'after' });
    expect(headerOf(newer)).toMatchObject({ alg: 'ES384', kid: 'p384-kid' });

    await expect(verifyJwt<{ sub: string }>(jwt, older)).resolves.toMatchObject({ sub: 'before' });
    await expect(verifyJwt<{ sub: string }>(jwt, newer)).resolves.toMatchObject({ sub: 'after' });
    expect(getJwks().keys.map((k) => [k.kid, k.alg])).toEqual([
      ['p384-kid', 'ES384'],
      ['old-kid', 'ES256'],
    ]);
  });

  it('refuses a token whose header names another method than its key calls for', async () => {
    const es384 = await signJwt(jwt, { sub: 'u1' });
    await expect(verifyJwt(jwt, withHeader(es384, { alg: 'ES256' }))).rejects.toThrow(
      'Token algorithm ES256 does not match its signing key',
    );

    configure(P256, KID);
    const es256 = await signJwt(jwt, { sub: 'u1' });
    await expect(verifyJwt(jwt, withHeader(es256, { alg: 'ES384' }))).rejects.toThrow(
      'Token algorithm ES384 does not match its signing key',
    );
  });

  it('refuses a token signed by one key that names the other key', async () => {
    process.env.JWT_PUBLIC_KEY_PREVIOUS = P256.publicPem;
    process.env.JWT_KID_PREVIOUS = 'old-kid';
    configure(P384, 'p384-kid');
    const token = await signJwt(jwt, { sub: 'u1' });
    await expect(verifyJwt(jwt, withHeader(token, { kid: 'old-kid' }))).rejects.toThrow(
      'Token algorithm ES384 does not match its signing key',
    );
  });

  it('refuses a method no accepted key uses', async () => {
    const token = await signJwt(jwt, { sub: 'u1' });
    for (const alg of ['ES512', 'RS256', 'PS256', 'HS384', 'EdDSA']) {
      await expect(verifyJwt(jwt, withHeader(token, { alg }))).rejects.toThrow(
        `Token algorithm ${alg} is not accepted`,
      );
    }
  });

  it('a key of a shape that is not accepted verifies nothing and is not published', async () => {
    const token = await new JwtService({}).signAsync(
      { sub: 'u1' },
      { secret: P521.privateKey as any, algorithm: 'ES512', keyid: 'p521-kid' },
    );
    process.env.JWT_PUBLIC_KEY = P521.publicPem;
    process.env.JWT_KID = 'p521-kid';
    resetKeyCacheForTests();

    expect(getJwks().keys).toEqual([]);
    await expect(verifyJwt(jwt, token)).rejects.toThrow('Token algorithm ES512 is not accepted');
    await expect(verifyJwt(jwt, withHeader(token, { alg: 'ES384' }))).rejects.toThrow('Unknown token signing key');
  });

  it('a signing key of a shape that is not accepted throws, and never falls back to HS256', async () => {
    configure(P521, 'p521-kid');
    expect(isAsymmetricSigningEnabled()).toBe(true);
    await expect(signJwt(jwt, { sub: 'u1' })).rejects.toThrow(
      'JWT_PRIVATE_KEY is ec secp521r1; accepted: EC P-256 (ES256) and EC P-384 (ES384)',
    );
  });
});
