import { UnauthorizedException, type INestApplication } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import bcrypt from 'bcryptjs';

import { HiveIDController } from 'src/modules/hiveid/hiveid.controller';
import { Roles } from 'src/common/auth/decorators/roles.decorator';
import { HiveIDService } from 'src/modules/hiveid/hiveid.service';
import { SUPER_ADMIN } from 'src/common/constants/roles';
import { AuthController } from '../auth.controller';
import { SignInLimiter } from './signInLimiter';
import { AuthService } from '../auth.service';
import type { Mock } from 'vitest';

/**
 * The sign-in routes over real HTTP: the real controllers and interceptor, the real AuthService and its
 * password check, a users table held in memory. Every request reaches the server from loopback carrying
 * `CF-Connecting-IP`, which is how a request arrives behind the reverse proxy.
 */
const PASSWORD = 'correct horse battery';
const WINDOW_MS = 15 * 60_000;

describe('failed sign-in limits over HTTP', () => {
  let app: INestApplication;
  let origin: string;
  let findOne: Mock<(email: string) => Promise<any>>;
  const clock = { now: 0 };

  beforeEach(async () => {
    clock.now = Date.parse('2026-12-28T12:00:00.000Z');
    const hash = await bcrypt.hash(PASSWORD, 4);
    // mustChangePassword stops signIn at the limited token, so a correct password answers 200 without a session.
    const users = new Map<string, any>(
      ['owner@x.org', 'second@x.org'].map((email) => [email, { email, password: hash, mustChangePassword: true }]),
    );
    findOne = vi.fn(async (email: string) => (users.has(email) ? { ...users.get(email) } : null));
    const none = {} as any;
    const authService = new AuthService(
      new JwtService({ secret: 'test-hs-secret' }),
      none,
      { findOne } as any,
      none,
      none,
      none,
      none,
      none,
      none,
      none,
      none,
      none,
    );
    // verify-existing checks the same password on the same accounts; only that check matters here.
    const hiveidService = {
      verifyExisting: async (body: { email: string; password: string }) => {
        const user = await findOne(body.email);
        if (!user || !(await bcrypt.compare(body.password, user.password))) throw new UnauthorizedException();
        return { status: 'linked' };
      },
    };
    const moduleRef = await Test.createTestingModule({
      controllers: [AuthController, HiveIDController],
      providers: [
        { provide: AuthService, useValue: authService },
        { provide: HiveIDService, useValue: hiveidService },
        {
          provide: SignInLimiter,
          useValue: new SignInLimiter(
            { windowMs: WINDOW_MS, perAccountAddress: 5, perAccount: 10, perAddress: 20 },
            { now: () => clock.now },
          ),
        },
      ],
    }).compile();
    app = moduleRef.createNestApplication();
    // One test answers 500 on purpose; its stack traces are not this suite's output.
    app.useLogger(false);
    await app.listen(0, '127.0.0.1');
    origin = `http://127.0.0.1:${app.getHttpServer().address().port}`;
  });

  afterEach(async () => {
    await app.close();
  });

  async function signIn(email: string, password: string, address: string, path = '/auth/login') {
    const response = await fetch(origin + path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': address },
      body: JSON.stringify({ email, password }),
    });
    clock.now += 1000;
    const body: any = await response.json();
    return { status: response.status, retryAfter: response.headers.get('retry-after'), body };
  }

  async function statuses(count: number, email: string, password: string, address: string) {
    const seen: number[] = [];
    for (let i = 0; i < count; i += 1) seen.push((await signIn(email, password, address)).status);
    return seen;
  }

  it('answers 401 to five wrong passwords, then 429 with Retry-After', async () => {
    expect(await statuses(5, 'owner@x.org', 'wrong', '198.51.100.7')).toEqual([401, 401, 401, 401, 401]);

    const refused = await signIn('owner@x.org', 'wrong', '198.51.100.7');
    expect(refused.status).toBe(429);
    // The first failure was 5 s ago, so the wait is the window less those 5 s.
    expect(refused.retryAfter).toBe(String(WINDOW_MS / 1000 - 5));
    expect(refused.body).toEqual({
      statusCode: 429,
      message: 'Too many failed sign-in attempts. Try again later.',
      error: 'Too Many Requests',
      retryAfterSeconds: WINDOW_MS / 1000 - 5,
    });
  });

  it('does not check a password while refusing: the right one from the refused address is not tried', async () => {
    await statuses(5, 'owner@x.org', 'wrong', '198.51.100.7');
    const lookups = findOne.mock.calls.length;

    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(429);
    expect(findOne.mock.calls.length).toBe(lookups);
  });

  it('signs the owner in from another address while the first one is refused', async () => {
    await statuses(6, 'owner@x.org', 'wrong', '198.51.100.7');

    const owner = await signIn('owner@x.org', PASSWORD, '203.0.113.9');
    expect(owner.status).toBe(200);
    expect(owner.body.mustChangePassword).toBe(true);
  });

  it('answers an account that does not exist exactly as one that does', async () => {
    const real: unknown[] = [];
    const absent: unknown[] = [];
    for (let i = 0; i < 7; i += 1) {
      const { status, body } = await signIn('owner@x.org', 'wrong', '198.51.100.7');
      real.push({ status, body: { ...body, retryAfterSeconds: undefined } });
    }
    for (let i = 0; i < 7; i += 1) {
      const { status, body } = await signIn('nobody@x.org', 'wrong', '203.0.113.9');
      absent.push({ status, body: { ...body, retryAfterSeconds: undefined } });
    }
    expect(absent).toEqual(real);
    expect(real.map((answer: any) => answer.status)).toEqual([401, 401, 401, 401, 401, 429, 429]);
  });

  it('starts the count again after the right password', async () => {
    expect(await statuses(4, 'owner@x.org', 'wrong', '198.51.100.7')).toEqual([401, 401, 401, 401]);
    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(200);
    expect(await statuses(6, 'owner@x.org', 'wrong', '198.51.100.7')).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it('lets the address try again when its failures are older than the window', async () => {
    await statuses(5, 'owner@x.org', 'wrong', '198.51.100.7');
    const refused = await signIn('owner@x.org', PASSWORD, '198.51.100.7');
    expect(refused.status).toBe(429);

    clock.now += Number(refused.retryAfter) * 1000;
    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(200);
  });

  it('refuses an address for every account after twenty failures across accounts', async () => {
    for (let i = 0; i < 20; i += 1) {
      expect((await signIn(`user${i}@x.org`, 'wrong', '198.51.100.7')).status).toBe(401);
    }
    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(429);
    expect((await signIn('owner@x.org', PASSWORD, '203.0.113.9')).status).toBe(200);
  });

  it('guards an account failed from ten addresses, and still signs its owner in from an eleventh', async () => {
    for (let i = 0; i < 10; i += 1) {
      expect((await signIn('owner@x.org', 'wrong', `203.0.113.${i}`)).status).toBe(401);
    }
    // One failure each: well under the five an address is allowed, refused because the account is guarded.
    expect((await signIn('owner@x.org', 'wrong', '203.0.113.4')).status).toBe(429);
    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(200);
    expect((await signIn('second@x.org', 'wrong', '203.0.113.4')).status).toBe(401);
  });

  it('counts /auth/hiveid/verify-existing against the same failures as /auth/login', async () => {
    const path = '/auth/hiveid/verify-existing';
    expect(await statuses(3, 'owner@x.org', 'wrong', '198.51.100.7')).toEqual([401, 401, 401]);
    expect((await signIn('owner@x.org', 'wrong', '198.51.100.7', path)).status).toBe(401);
    expect((await signIn('owner@x.org', 'wrong', '198.51.100.7', path)).status).toBe(401);

    const refused = await signIn('owner@x.org', PASSWORD, '198.51.100.7', path);
    expect(refused.status).toBe(429);
    expect(refused.retryAfter).toBe(String(WINDOW_MS / 1000 - 5));
    expect((await signIn('owner@x.org', PASSWORD, '198.51.100.7')).status).toBe(429);
    expect((await signIn('owner@x.org', PASSWORD, '203.0.113.9', path)).status).toBe(200);
  });

  it('does not count a request the handler refused for another reason', async () => {
    findOne.mockRejectedValue(new Error('database unreachable'));
    expect(await statuses(8, 'owner@x.org', 'wrong', '198.51.100.7')).toEqual(new Array(8).fill(500));
    findOne.mockReset();
    findOne.mockImplementation(async () => null);
    expect((await signIn('owner@x.org', 'wrong', '198.51.100.7')).status).toBe(401);
  });

  it('reports its counts to GET /auth/sign-in-limits without an account or an address', async () => {
    await statuses(6, 'owner@x.org', 'wrong', '198.51.100.7');

    const response = await fetch(origin + '/auth/sign-in-limits');
    const text = await response.text();
    expect(JSON.parse(text)).toMatchObject({
      limits: { windowSeconds: 900, perAccountAddress: 5, perAccount: 10, perAddress: 20 },
      tracked: { accounts: 1, addresses: 1, failures: 5 },
      failed: 5,
      refused: { byAddress: 0, byAccount: 1 },
    });
    for (const value of ['owner', 'x.org', '198.51']) expect(text).not.toContain(value);
  });

  it('keeps GET /auth/sign-in-limits for super-admins', () => {
    expect(new Reflector().get(Roles, AuthController.prototype.signInLimits)).toEqual([SUPER_ADMIN]);
  });
});
