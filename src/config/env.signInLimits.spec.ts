import { loadEnv } from './env';

/** The boot reads the sign-in limit settings, so a malformed one stops the service before it serves a request. */
describe('loadEnv and the sign-in limit settings', () => {
  const NAMES = [
    'SIGN_IN_FAILURE_WINDOW_SECONDS',
    'SIGN_IN_FAILURES_PER_ACCOUNT_ADDRESS',
    'SIGN_IN_FAILURES_PER_ACCOUNT',
    'SIGN_IN_FAILURES_PER_ADDRESS',
    'CLIENT_IP_HEADER',
  ];
  const saved = new Map<string, string | undefined>();

  beforeEach(() => {
    for (const name of NAMES) {
      saved.set(name, process.env[name]);
      delete process.env[name];
    }
  });

  afterEach(() => {
    for (const name of NAMES) {
      const value = saved.get(name);
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it('boots with none of them set', () => {
    expect(() => loadEnv()).not.toThrow();
  });

  it('refuses to boot on a limit of zero', () => {
    process.env.SIGN_IN_FAILURES_PER_ADDRESS = '0';
    expect(() => loadEnv()).toThrow(/invalid SIGN_IN_FAILURES_PER_ADDRESS '0'/);
  });

  it('refuses to boot on a limit that is not a number', () => {
    process.env.SIGN_IN_FAILURES_PER_ACCOUNT = 'off';
    expect(() => loadEnv()).toThrow(/invalid SIGN_IN_FAILURES_PER_ACCOUNT 'off'/);
  });

  it('refuses to boot on a client address header that is not a header name', () => {
    process.env.CLIENT_IP_HEADER = 'x real ip';
    expect(() => loadEnv()).toThrow(/invalid CLIENT_IP_HEADER/);
  });
});
