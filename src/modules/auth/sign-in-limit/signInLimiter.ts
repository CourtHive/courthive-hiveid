import { createHash } from 'node:crypto';

/**
 * Limits on failed sign-ins.
 *
 * Three rules, all over one sliding window (15 minutes by default):
 *
 * 1. ADDRESS. `perAddress` failed sign-ins from one address, for any accounts: that address is refused
 *    until enough of its failures are older than the window. This is the rule that stops one source
 *    trying many accounts.
 * 2. ACCOUNT FROM ONE ADDRESS. `perAccountAddress` failed sign-ins for one account from one address:
 *    that address is refused for that account, likewise.
 * 3. ACCOUNT FROM EVERYWHERE. `perAccount` failed sign-ins for one account from all addresses together:
 *    the account is guarded for as long as that stays true. While guarded, an address that has already
 *    failed for it is refused, and an address that has not gets one attempt.
 *
 * The account is never locked as a whole, on purpose. A lock on the account alone lets anyone keep its
 * owner out for as long as they keep failing: every rule here is keyed on the address that failed, so the
 * owner, arriving from an address that has not failed for the account, is always tried, and a correct
 * password signs them in while the account is under attack. The price is that an attacker with many
 * addresses gets one guess per address per window against a guarded account, not none.
 *
 * Nothing extends a wait. A refused attempt is not a failure and is not recorded, so retrying while
 * refused costs nothing and the wait ends when the failures that caused it age out.
 *
 * A successful sign-in forgives that account's failures from that address, and nothing else: failures
 * against other accounts from the same address stay, so signing in to one's own account does not buy
 * more guesses at someone else's.
 *
 * An attempt is counted from the moment it starts, not when its password check ends. Without that, a
 * burst sent together would all pass the check before the first of them had failed.
 *
 * STATE IS IN PROCESS MEMORY, a deliberate choice. The service runs as one process
 * (`ecosystem.config.js`: `instances: 1`), so one map is the whole truth. A restart forgets the
 * failures, which hands a waiting address its attempts back early; nobody outside can cause a restart.
 * Run more than one process and each keeps its own counts, so every limit is multiplied by the number
 * of processes: move this state to the shared database before doing that. `snapshot()` is served to
 * super-admins at `GET /auth/sign-in-limits`.
 *
 * MEMORY IS BOUNDED by one number: at most `maxFailures` failures are remembered (100,000 by default).
 * Past that the oldest is forgotten, which hands the address that made it an attempt back early. Only a
 * source with thousands of addresses reaches the bound, and it is counted (`forgotten`) and logged when
 * it happens. There is no smaller bound per account: one would let a source with a few hundred addresses
 * push its own failures out of a guarded account and guess again.
 *
 * Accounts and addresses are kept only as SHA-256 digests. No email or address is stored here in the
 * clear, logged, or returned by `snapshot()`.
 */

export interface SignInLimits {
  /** The sliding window, in milliseconds. */
  windowMs: number;
  /** Failed sign-ins for one account from one address before that address waits (rule 2). */
  perAccountAddress: number;
  /** Failed sign-ins for one account from all addresses before the account is guarded (rule 3). */
  perAccount: number;
  /** Failed sign-ins from one address, for any accounts, before that address waits (rule 1). */
  perAddress: number;
}

export type RefusalRule = 'address' | 'account';

export interface SignInAttempt {
  /** The credentials were wrong. The attempt stays counted as a failure. */
  fail(): void;
  /** The credentials were right. Forgives this account's failures from this address. */
  succeed(): void;
  /** The attempt ended some other way (a fault, a malformed request). It counts for nothing. */
  abandon(): void;
}

export type SignInDecision =
  { allowed: true; attempt: SignInAttempt } | { allowed: false; rule: RefusalRule; retryAfterSeconds: number };

export interface SignInLimiterSnapshot {
  limits: { windowSeconds: number; perAccountAddress: number; perAccount: number; perAddress: number };
  /** The most failures remembered at once. */
  maxFailures: number;
  /** When this process started counting. `failed`, `refused` and `forgotten` are since then. */
  since: string;
  /** Failures inside the window now, and the accounts and addresses that hold them. */
  tracked: { accounts: number; addresses: number; failures: number };
  failed: number;
  refused: { byAddress: number; byAccount: number };
  /** Failures dropped before they aged out, because `maxFailures` was reached. */
  forgotten: number;
}

export interface SignInLimiterOptions {
  now?: () => number;
  maxFailures?: number;
  /** Receives a line when a count reaches 1, 10, 100, 1000 and then every 50th. Counts only. */
  warn?: (line: string) => void;
}

interface Failure {
  at: number;
  account: string;
  address: string;
}

/** Most failures remembered at once. Past it the oldest is forgotten. */
const MAX_FAILURES = 100_000;

export class SignInLimiter {
  private readonly byAccount = new Map<string, Failure[]>();
  private readonly byAddress = new Map<string, Failure[]>();
  /** Every remembered failure, oldest first. Each list above holds its failures in the same order. */
  private readonly held = new Set<Failure>();
  private readonly counts = { failed: 0, refusedByAddress: 0, refusedByAccount: 0, forgotten: 0 };
  private readonly clock: () => number;
  private readonly maxFailures: number;
  private readonly warn?: (line: string) => void;
  private readonly since: string;
  private latest = 0;

  constructor(
    private readonly limits: SignInLimits,
    options: SignInLimiterOptions = {},
  ) {
    this.clock = options.now ?? Date.now;
    this.maxFailures = options.maxFailures ?? MAX_FAILURES;
    this.warn = options.warn;
    this.since = new Date(this.now()).toISOString();
  }

  /**
   * Ask to try a sign-in. `account` is the email as submitted; `address` is the client address. An allowed
   * attempt MUST be closed with exactly one of `fail`, `succeed` or `abandon`; until then it counts as a failure.
   */
  begin(account: string, address: string): SignInDecision {
    const now = this.now();
    this.expire(now);
    const accountKey = digest('account', account.trim().toLowerCase());
    const addressKey = digest('address', address);
    const fromAddress = this.byAddress.get(addressKey) ?? [];
    const forAccount = this.byAccount.get(accountKey) ?? [];

    if (fromAddress.length >= this.limits.perAddress) {
      this.count('refusedByAddress', 'sign-ins refused under the address limit');
      return this.refusal(this.until(fromAddress, this.limits.perAddress, now), 'address');
    }

    const fromThisAddress = forAccount.filter((failure) => failure.address === addressKey);
    const guarded = forAccount.length >= this.limits.perAccount;
    if (fromThisAddress.length >= (guarded ? 1 : this.limits.perAccountAddress)) {
      this.count('refusedByAccount', 'sign-ins refused under the account limit');
      const ownWait = this.until(fromThisAddress, this.limits.perAccountAddress, now);
      // Guarded, the address is tried again when its own failures have aged out, or when the guard has lifted
      // and its own count is back under the ordinary allowance, whichever comes first.
      const wait = guarded
        ? Math.min(
            this.until(fromThisAddress, 1, now),
            Math.max(this.until(forAccount, this.limits.perAccount, now), ownWait),
          )
        : ownWait;
      return this.refusal(wait, 'account');
    }

    const failure: Failure = { at: now, account: accountKey, address: addressKey };
    this.hold(failure);

    let open = true;
    const close = (outcome: () => void) => () => {
      if (!open) return;
      open = false;
      outcome();
    };
    return {
      allowed: true,
      attempt: {
        fail: close(() => {
          this.counts.failed += 1;
        }),
        succeed: close(() => this.forgive(accountKey, addressKey)),
        abandon: close(() => this.drop(failure)),
      },
    };
  }

  snapshot(): SignInLimiterSnapshot {
    this.expire(this.now());
    const { windowMs, perAccountAddress, perAccount, perAddress } = this.limits;
    return {
      limits: { windowSeconds: windowMs / 1000, perAccountAddress, perAccount, perAddress },
      maxFailures: this.maxFailures,
      since: this.since,
      tracked: { accounts: this.byAccount.size, addresses: this.byAddress.size, failures: this.held.size },
      failed: this.counts.failed,
      refused: { byAddress: this.counts.refusedByAddress, byAccount: this.counts.refusedByAccount },
      forgotten: this.counts.forgotten,
    };
  }

  /** The time, never earlier than the last one read: a clock set back must not reorder what is remembered. */
  private now(): number {
    this.latest = Math.max(this.latest, this.clock());
    return this.latest;
  }

  private refusal(waitMs: number, rule: RefusalRule): SignInDecision {
    return { allowed: false, rule, retryAfterSeconds: Math.max(1, Math.ceil(waitMs / 1000)) };
  }

  /** How long until fewer than `limit` of these failures (oldest first) are inside the window. */
  private until(failures: Failure[], limit: number, now: number): number {
    if (failures.length < limit) return 0;
    return failures[failures.length - limit].at + this.limits.windowMs - now;
  }

  private hold(failure: Failure) {
    this.held.add(failure);
    for (const [map, key] of this.places(failure)) {
      const list = map.get(key);
      if (list) list.push(failure);
      else map.set(key, [failure]);
    }
    while (this.held.size > this.maxFailures) {
      this.drop(this.held.values().next().value as Failure);
      this.count('forgotten', 'failed sign-ins forgotten early, the limiter being at its bound');
    }
  }

  /** Forget the failures that have left the window. They are the oldest, so they are at the front. */
  private expire(now: number) {
    for (const failure of this.held) {
      if (failure.at > now - this.limits.windowMs) return;
      this.drop(failure);
    }
  }

  private forgive(account: string, address: string) {
    for (const failure of this.byAccount.get(account)?.filter((held) => held.address === address) ?? []) {
      this.drop(failure);
    }
  }

  private drop(failure: Failure) {
    if (!this.held.delete(failure)) return;
    for (const [map, key] of this.places(failure)) {
      const list = map.get(key);
      if (!list) continue;
      const index = list.indexOf(failure);
      if (index >= 0) list.splice(index, 1);
      if (!list.length) map.delete(key);
    }
  }

  private places(failure: Failure): [Map<string, Failure[]>, string][] {
    return [
      [this.byAccount, failure.account],
      [this.byAddress, failure.address],
    ];
  }

  private count(name: keyof SignInLimiter['counts'], what: string) {
    const count = (this.counts[name] += 1);
    if (count === 1 || count === 10 || count === 100 || count === 1000 || (count > 1000 && count % 50 === 0)) {
      this.warn?.(`${count} ${what} since this process started`);
    }
  }
}

function digest(kind: string, value: string): string {
  return createHash('sha256').update(kind).update('\0').update(value).digest('base64url');
}
