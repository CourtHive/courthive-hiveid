import { Logger, type INestApplication } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import bcrypt from 'bcryptjs';

import { USER_STORAGE } from 'src/storage/interfaces';
import { AppModule } from 'src/app.module';

/**
 * The whole application, as `main.ts` builds it, with only the users table and the signing secret replaced
 * (a correct password ends in a signed token, and this environment holds no key). The other suites
 * prove what the limits do. This one proves the application is wired to them: the interceptor resolves
 * in both modules that use it, both routes count against ONE limiter built from the default settings,
 * and the global guards still stand in front of the counts route.
 */
describe('failed sign-in limits in the assembled application', () => {
  let app: INestApplication;
  let origin: string;

  beforeAll(async () => {
    const hash = await bcrypt.hash('correct horse battery', 4);
    const users = new Map<string, any>([
      ['owner@x.org', { email: 'owner@x.org', password: hash, mustChangePassword: true }],
    ]);
    const findOne = async (email: string) => (users.has(email) ? { ...users.get(email) } : null);
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(USER_STORAGE)
      .useValue({ findOne })
      .overrideProvider(JwtService)
      .useValue(new JwtService({ secret: 'test-hs-secret' }))
      .compile();
    app = moduleRef.createNestApplication();
    app.useLogger(false);
    await app.listen(0, '127.0.0.1');
    origin = `http://127.0.0.1:${app.getHttpServer().address().port}`;
  });

  afterAll(async () => {
    await app?.close();
  });

  const post = (path: string, password: string, address: string) =>
    fetch(origin + path, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': address },
      body: JSON.stringify({ email: 'owner@x.org', password }),
    });

  it('limits /auth/login with no setting at all, and /auth/hiveid/verify-existing shares the count', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    for (let i = 0; i < 3; i += 1) expect((await post('/auth/login', 'wrong', '198.51.100.7')).status).toBe(401);
    for (let i = 0; i < 2; i += 1) {
      expect((await post('/auth/hiveid/verify-existing', 'wrong', '198.51.100.7')).status).toBe(401);
    }

    for (const path of ['/auth/login', '/auth/hiveid/verify-existing']) {
      const refused = await post(path, 'correct horse battery', '198.51.100.7');
      expect(refused.status).toBe(429);
      expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(890);
      expect(Number(refused.headers.get('retry-after'))).toBeLessThanOrEqual(900);
    }

    const owner = await post('/auth/login', 'correct horse battery', '203.0.113.9');
    expect(owner.status).toBe(200);

    // The first refusal is logged, as a count: no account and no address.
    const lines = warn.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('refused'));
    warn.mockRestore();
    expect(lines).toEqual(['1 sign-ins refused under the account limit since this process started']);
  });

  it('keeps the counts route behind the guards', async () => {
    expect((await fetch(origin + '/auth/sign-in-limits')).status).toBe(401);
  });
});
