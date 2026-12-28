import { SignInLimiter, type SignInAttempt, type SignInLimits } from './signInLimiter';

const MINUTE = 60_000;
const LIMITS: SignInLimits = { windowMs: 15 * MINUTE, perAccountAddress: 5, perAccount: 10, perAddress: 20 };

function make(limits: Partial<SignInLimits> = {}, maxFailures?: number) {
  const clock = { now: Date.parse('2026-12-28T12:00:00.000Z') };
  const lines: string[] = [];
  const limiter = new SignInLimiter(
    { ...LIMITS, ...limits },
    { now: () => clock.now, maxFailures, warn: (line) => lines.push(line) },
  );
  const begin = (account: string, address: string): SignInAttempt => {
    const decision = limiter.begin(account, address);
    if (!decision.allowed) throw new Error(`refused under the ${decision.rule} limit`);
    return decision.attempt;
  };
  /** `count` wrong passwords for one account from one address, one second apart. */
  const fail = (account: string, address: string, count = 1) => {
    for (let i = 0; i < count; i += 1) {
      begin(account, address).fail();
      clock.now += 1000;
    }
  };
  return { limiter, clock, begin, fail, lines };
}

describe('one account from one address', () => {
  it('tries the allowed number of wrong passwords, then refuses and says when to come back', () => {
    const { limiter, clock, fail } = make();
    const first = clock.now;
    fail('owner@x.org', '198.51.100.7', 5);

    const decision = limiter.begin('owner@x.org', '198.51.100.7');
    expect(decision).toEqual({
      allowed: false,
      rule: 'account',
      retryAfterSeconds: (first + LIMITS.windowMs - clock.now) / 1000,
    });
  });

  it('does not count a refused attempt, so retrying while refused never lengthens the wait', () => {
    const { limiter, clock, fail } = make();
    const first = clock.now;
    fail('owner@x.org', '198.51.100.7', 5);

    for (let i = 0; i < 500; i += 1) {
      expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);
      clock.now += 1000;
    }
    expect(limiter.snapshot().failed).toBe(5);

    clock.now = first + LIMITS.windowMs - 1;
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);
    clock.now = first + LIMITS.windowMs;
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(true);
  });

  it('forgives the failures when the right password arrives', () => {
    const { begin, fail, limiter } = make();
    fail('owner@x.org', '198.51.100.7', 4);
    begin('owner@x.org', '198.51.100.7').succeed();

    fail('owner@x.org', '198.51.100.7', 5);
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);
  });

  it('reads an email the same whatever its case or padding', () => {
    const { limiter, fail } = make();
    fail('Owner@X.org', '198.51.100.7', 3);
    fail('  owner@x.org ', '198.51.100.7', 2);
    expect(limiter.begin('OWNER@X.ORG', '198.51.100.7').allowed).toBe(false);
  });

  it('counts an attempt from the moment it starts, so a burst cannot all slip past', () => {
    const { limiter } = make();
    const burst = Array.from({ length: 12 }, () => limiter.begin('owner@x.org', '198.51.100.7'));
    expect(burst.filter((decision) => decision.allowed)).toHaveLength(5);
  });

  it('gives the attempt back when it ended for a reason that was not the password', () => {
    const { limiter, begin } = make();
    const attempts = Array.from({ length: 5 }, () => begin('owner@x.org', '198.51.100.7'));
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);

    attempts[0].abandon();
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(true);
  });

  it('closes an attempt once: a failure cannot be turned into a success afterwards', () => {
    const { limiter, begin, fail } = make();
    fail('owner@x.org', '198.51.100.7', 4);
    const last = begin('owner@x.org', '198.51.100.7');
    last.fail();
    last.succeed();
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);
  });
});

describe('one address against many accounts', () => {
  it('refuses the address for every account once it has failed the allowed number of times', () => {
    const { limiter, clock, fail } = make();
    const first = clock.now;
    for (let i = 0; i < 20; i += 1) fail(`user${i}@x.org`, '198.51.100.7');

    expect(limiter.begin('someone-new@x.org', '198.51.100.7')).toEqual({
      allowed: false,
      rule: 'address',
      retryAfterSeconds: (first + LIMITS.windowMs - clock.now) / 1000,
    });
    expect(limiter.begin('someone-new@x.org', '203.0.113.9').allowed).toBe(true);
  });

  it('does not let a sign-in to one account buy more guesses at the others', () => {
    const { limiter, begin, fail } = make();
    for (let i = 0; i < 19; i += 1) fail(`victim${i}@x.org`, '198.51.100.7');
    begin('attacker@x.org', '198.51.100.7').succeed();

    fail('victim19@x.org', '198.51.100.7');
    expect(limiter.begin('victim20@x.org', '198.51.100.7')).toMatchObject({ allowed: false, rule: 'address' });
  });

  it('forgives only the failures of the account that signed in', () => {
    const { limiter, begin, fail } = make();
    fail('clumsy@x.org', '198.51.100.7', 4);
    for (let i = 0; i < 15; i += 1) fail(`other${i}@x.org`, '198.51.100.7');
    begin('clumsy@x.org', '198.51.100.7').succeed();

    // 15 failures are left against the address; five more reach its limit of 20.
    for (let i = 0; i < 5; i += 1) fail(`more${i}@x.org`, '198.51.100.7');
    expect(limiter.begin('clumsy@x.org', '198.51.100.7')).toMatchObject({ allowed: false, rule: 'address' });
  });
});

describe('one account attacked from many addresses', () => {
  const attack = (fail: (account: string, address: string) => void, from = 0, count = 10) => {
    for (let i = from; i < from + count; i += 1) fail('owner@x.org', `203.0.113.${i}`);
  };

  it('guards the account: an address that has failed waits, a new address gets one attempt', () => {
    const { limiter, fail } = make();
    attack(fail);

    expect(limiter.begin('owner@x.org', '203.0.113.3')).toMatchObject({ allowed: false, rule: 'account' });

    fail('owner@x.org', '203.0.113.200');
    expect(limiter.begin('owner@x.org', '203.0.113.200')).toMatchObject({ allowed: false, rule: 'account' });
  });

  it('never locks the owner out: the right password from an address that has not failed signs in', () => {
    const { limiter, clock, begin, fail } = make();
    // Three hours of attack, ten new addresses every five minutes, the account guarded throughout.
    for (let round = 0; round < 36; round += 1) {
      for (let i = 0; i < 10; i += 1) fail('owner@x.org', `10.${round}.${i}.1`);
      expect(limiter.begin('owner@x.org', `10.${round}.0.1`).allowed).toBe(false);

      const owner = limiter.begin('owner@x.org', '198.51.100.7');
      expect(owner.allowed).toBe(true);
      if (owner.allowed) owner.attempt.succeed();
      clock.now += 5 * MINUTE;
    }
    begin('owner@x.org', '198.51.100.7').succeed();
  });

  it('lets the owner try again after a mistake once that one failure has aged out, attack or no attack', () => {
    const { limiter, clock, fail } = make();
    attack(fail);
    const mistake = clock.now;
    fail('owner@x.org', '198.51.100.7');
    expect(limiter.begin('owner@x.org', '198.51.100.7')).toMatchObject({ allowed: false, rule: 'account' });

    // The attack continues, so the guard stays up.
    clock.now = mistake + LIMITS.windowMs - 20_000;
    attack(fail, 100);
    clock.now = mistake + LIMITS.windowMs;
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(true);
  });

  it('says to come back when the guard lifts, if that is sooner than the address own failure ageing out', () => {
    const { limiter, clock, fail } = make();
    const first = clock.now;
    attack(fail);
    clock.now += 5 * MINUTE;
    fail('owner@x.org', '198.51.100.7');

    // The guard lifts when the first of the ten attack failures ages out; the owner's own failure is newer.
    const decision = limiter.begin('owner@x.org', '198.51.100.7');
    expect(decision).toEqual({
      allowed: false,
      rule: 'account',
      retryAfterSeconds: (first + 1000 + LIMITS.windowMs - clock.now) / 1000,
    });
  });

  it('lifts the guard when the failures age out', () => {
    const { limiter, clock, fail } = make();
    attack(fail);
    clock.now += LIMITS.windowMs;
    fail('owner@x.org', '203.0.113.3', 4);
    expect(limiter.begin('owner@x.org', '203.0.113.3').allowed).toBe(true);
  });
});

describe('what the limiter holds', () => {
  it('reports counts, and no account or address', () => {
    const { limiter, begin, fail } = make();
    fail('owner@x.org', '198.51.100.7', 5);
    limiter.begin('owner@x.org', '198.51.100.7');
    begin('other@x.org', '203.0.113.9').succeed();

    const snapshot = limiter.snapshot();
    expect(snapshot).toEqual({
      limits: { windowSeconds: 900, perAccountAddress: 5, perAccount: 10, perAddress: 20 },
      maxFailures: 100_000,
      since: '2026-12-28T12:00:00.000Z',
      tracked: { accounts: 1, addresses: 1, failures: 5 },
      failed: 5,
      refused: { byAddress: 0, byAccount: 1 },
      forgotten: 0,
    });
    const sent = JSON.stringify(snapshot);
    for (const value of ['owner', 'x.org', '198.51', '203.0']) expect(sent).not.toContain(value);
  });

  it('forgets an account and an address when their failures have aged out', () => {
    const { limiter, clock, fail } = make();
    fail('owner@x.org', '198.51.100.7', 3);
    clock.now += LIMITS.windowMs;
    expect(limiter.snapshot().tracked).toEqual({ accounts: 0, addresses: 0, failures: 0 });
  });

  it('forgets a forgiven account and an abandoned attempt at once', () => {
    const { limiter, begin, fail } = make();
    fail('owner@x.org', '198.51.100.7', 3);
    begin('owner@x.org', '198.51.100.7').succeed();
    begin('other@x.org', '203.0.113.9').abandon();
    expect(limiter.snapshot().tracked).toEqual({ accounts: 0, addresses: 0, failures: 0 });
  });

  it('never remembers more failures than its bound, forgetting the oldest and counting each one', () => {
    const { limiter, fail, lines } = make({}, 50);
    for (let i = 0; i < 400; i += 1) fail(`user${i}@x.org`, `10.0.${i % 250}.${Math.floor(i / 250)}`);

    const snapshot = limiter.snapshot();
    expect(snapshot.tracked).toEqual({ accounts: 50, addresses: 50, failures: 50 });
    expect(snapshot.forgotten).toBe(350);
    expect(lines).toEqual([
      '1 failed sign-ins forgotten early, the limiter being at its bound since this process started',
      '10 failed sign-ins forgotten early, the limiter being at its bound since this process started',
      '100 failed sign-ins forgotten early, the limiter being at its bound since this process started',
    ]);
    // The newest are the ones kept.
    expect(limiter.begin('user399@x.org', '10.0.149.1')).toMatchObject({ allowed: true });
  });

  it('keeps a guard up against more addresses than any one account was ever bounded to', () => {
    const { limiter, fail } = make();
    // 300 addresses, one wrong password each. Every one of them is still remembered, so none gets a second guess.
    for (let i = 0; i < 300; i += 1) fail('owner@x.org', `10.1.${i}.1`);
    for (let i = 0; i < 300; i += 1) {
      expect(limiter.begin('owner@x.org', `10.1.${i}.1`)).toMatchObject({ allowed: false, rule: 'account' });
    }
    expect(limiter.snapshot().failed).toBe(300);
  });

  it('reports refusals as counts at the 1st, 10th and 100th under each rule, with no account or address', () => {
    const { limiter, fail, lines } = make();
    fail('owner@x.org', '198.51.100.7', 5);
    for (let i = 0; i < 120; i += 1) limiter.begin('owner@x.org', '198.51.100.7');
    for (let i = 0; i < 15; i += 1) fail(`user${i}@x.org`, '198.51.100.7');
    for (let i = 0; i < 12; i += 1) limiter.begin('someone@x.org', '198.51.100.7');

    expect(lines).toEqual([
      '1 sign-ins refused under the account limit since this process started',
      '10 sign-ins refused under the account limit since this process started',
      '100 sign-ins refused under the account limit since this process started',
      '1 sign-ins refused under the address limit since this process started',
      '10 sign-ins refused under the address limit since this process started',
    ]);
  });

  it('is not confused by a clock that is set back', () => {
    const { limiter, clock, fail } = make();
    fail('owner@x.org', '198.51.100.7', 5);
    clock.now -= 60 * MINUTE;
    expect(limiter.begin('owner@x.org', '198.51.100.7')).toMatchObject({ allowed: false, rule: 'account' });
    expect(limiter.snapshot().tracked.failures).toBe(5);
  });

  it('keeps its counts to itself: a second limiter starts from nothing (one process, one count)', () => {
    const { limiter, fail } = make();
    fail('owner@x.org', '198.51.100.7', 5);
    expect(limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(false);
    expect(make().limiter.begin('owner@x.org', '198.51.100.7').allowed).toBe(true);
  });
});
