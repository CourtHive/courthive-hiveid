import { resolveSignInLimits } from './signInLimits';

describe('resolveSignInLimits', () => {
  it('is on with no setting at all', () => {
    expect(resolveSignInLimits({})).toEqual({
      windowMs: 900_000,
      perAccountAddress: 5,
      perAccount: 10,
      perAddress: 20,
    });
  });

  it('reads each setting', () => {
    expect(
      resolveSignInLimits({
        SIGN_IN_FAILURE_WINDOW_SECONDS: '60',
        SIGN_IN_FAILURES_PER_ACCOUNT_ADDRESS: '3',
        SIGN_IN_FAILURES_PER_ACCOUNT: ' 6 ',
        SIGN_IN_FAILURES_PER_ADDRESS: '12',
      }),
    ).toEqual({ windowMs: 60_000, perAccountAddress: 3, perAccount: 6, perAddress: 12 });
  });

  it('treats an empty setting as unset', () => {
    expect(resolveSignInLimits({ SIGN_IN_FAILURES_PER_ADDRESS: '' }).perAddress).toBe(20);
  });

  it.each(['0', '-1', 'off', 'false', 'none', '1.5', '1e3', 'Infinity', '9999999999'])(
    'refuses %s: no value turns a limit off',
    (value) => {
      for (const name of [
        'SIGN_IN_FAILURE_WINDOW_SECONDS',
        'SIGN_IN_FAILURES_PER_ACCOUNT_ADDRESS',
        'SIGN_IN_FAILURES_PER_ACCOUNT',
        'SIGN_IN_FAILURES_PER_ADDRESS',
      ]) {
        expect(() => resolveSignInLimits({ [name]: value })).toThrow(new RegExp(`invalid ${name}`));
      }
    },
  );
});
