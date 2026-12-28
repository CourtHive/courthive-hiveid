import type { SignInLimits } from './signInLimiter';

/**
 * The sign-in limits, read from the environment. They are on by default and nothing turns them off: an
 * unset value is the default, and a value that is not a whole number in range stops the boot. A setting
 * read as "no limit" by mistake would be an open door nobody notices.
 */

const SETTINGS = {
  windowSeconds: { name: 'SIGN_IN_FAILURE_WINDOW_SECONDS', fallback: 900, max: 86_400 },
  perAccountAddress: { name: 'SIGN_IN_FAILURES_PER_ACCOUNT_ADDRESS', fallback: 5, max: 1_000_000 },
  perAccount: { name: 'SIGN_IN_FAILURES_PER_ACCOUNT', fallback: 10, max: 1_000_000 },
  perAddress: { name: 'SIGN_IN_FAILURES_PER_ADDRESS', fallback: 20, max: 1_000_000 },
} as const;

function read(env: NodeJS.ProcessEnv, setting: { name: string; fallback: number; max: number }): number {
  const raw = env[setting.name]?.trim();
  if (!raw) return setting.fallback;
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 1 || value > setting.max) {
    throw new Error(`courthive-hiveid: invalid ${setting.name} '${raw}' (a whole number from 1 to ${setting.max})`);
  }
  return value;
}

export function resolveSignInLimits(env: NodeJS.ProcessEnv = process.env): SignInLimits {
  return {
    windowMs: read(env, SETTINGS.windowSeconds) * 1000,
    perAccountAddress: read(env, SETTINGS.perAccountAddress),
    perAccount: read(env, SETTINGS.perAccount),
    perAddress: read(env, SETTINGS.perAddress),
  };
}
