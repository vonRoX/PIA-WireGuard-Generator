/**
 * Staying signed in: what is remembered, when it is renewed, and which refusals
 * are allowed to end a session.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { Session } from '../resources/js/core/session.js';
import { Prefs, Keys } from '../resources/js/core/prefs.js';
import { HttpClient } from '../resources/js/core/http.js';
import { PiaClient, TOKEN_LIFETIME_MS } from '../resources/js/core/pia.js';
import { AppError, ErrorCode, httpStatusToError } from '../resources/js/core/errors.js';
import { memoryStorage } from './helpers.js';

const LOGIN = { username: 'p1234567', password: 'hunter2' };
const PEER = { peerIp: '10.1.2.3', serverKey: 'k', serverIp: '1.2.3.4', serverPort: 1337 };
const REGION = { id: 'czech', name: 'Czech', servers: [{ ip: '1.1.1.1', cn: 'a' }, { ip: '2.2.2.2', cn: 'b' }] };
const FIRST = () => 0;

const vault = {
  async seal(login) { return `sealed:${Buffer.from(JSON.stringify(login)).toString('hex')}`; },
  async open(sealed) { return JSON.parse(Buffer.from(sealed.slice('sealed:'.length), 'hex').toString()); },
};

/**
 * @param {object} [options]
 * @param {(call: {token: string, cn: string}) => Error|null} [options.refuse] what a VPN server answers
 * @param {Error} [options.loginFails]
 * @param {object|null} [options.withVault]
 */
function setUp({ refuse = () => null, loginFails = null, withVault = vault, seed = {} } = {}) {
  const log = [];
  const control = { loginFails };
  let issued = 0;
  const pia = {
    async login(username, password) {
      log.push(`login ${username}/${password}`);
      if (control.loginFails) throw control.loginFails;
      return `token-${++issued}`;
    },
    async addKey({ token, server }) {
      log.push(`addKey ${token}@${server.cn}`);
      const error = refuse({ token, cn: server.cn });
      if (error) throw error;
      return PEER;
    },
  };
  const storage = memoryStorage(seed);
  const prefs = new Prefs(storage);
  const session = new Session({ pia, prefs, vault: withVault });
  return { session, storage, prefs, log, control, pia };
}

const signInRemembered = (session) => session.signIn({ ...LOGIN, staySignedIn: true, remember: true });

/** The same computer, the app started again. */
const relaunch = ({ pia, prefs }, withVault = vault) => new Session({ pia, prefs, vault: withVault });

const age = (storage, ms) => storage.map.set(Keys.AUTH_TOKEN_ISSUED_AT, String(Date.now() - ms));

describe('remembering a password', () => {
  test('stores it sealed, and only when asked', async () => {
    for (const [staySignedIn, remember] of [[false, false], [true, false], [false, true]]) {
      const { session, storage } = setUp();
      await session.signIn({ ...LOGIN, staySignedIn, remember });
      assert.equal(storage.map.has(Keys.SAVED_LOGIN), false, `stay=${staySignedIn} remember=${remember}`);
    }

    const { session, storage } = setUp();
    await signInRemembered(session);
    assert.match(storage.map.get(Keys.SAVED_LOGIN), /^sealed:/);
    for (const value of storage.map.values()) assert.ok(!value.includes(LOGIN.password), 'the password is on disk');
  });

  test('is not possible where there is no vault, whatever the form says', async () => {
    const { session, storage } = setUp({ withVault: null });
    assert.equal(session.canRemember, false);

    await signInRemembered(session);
    assert.equal(storage.map.has(Keys.SAVED_LOGIN), false);
  });

  test('a failure to save is a warning, not a failed sign-in', async () => {
    const broken = { ...vault, seal: async () => { throw new AppError(ErrorCode.STORAGE, 'could not encrypt'); } };
    const { session, storage } = setUp({ withVault: broken });

    const { warning } = await signInRemembered(session);

    assert.equal(warning.message, 'could not encrypt');
    assert.equal(session.token, 'token-1');
    assert.equal(storage.map.has(Keys.SAVED_LOGIN), false);
  });

  test('signing in without it forgets the one saved before', async () => {
    const { session, storage } = setUp();
    await signInRemembered(session);
    await session.signIn({ ...LOGIN, staySignedIn: true, remember: false });

    assert.equal(storage.map.has(Keys.SAVED_LOGIN), false);
    assert.equal(session.hasSavedLogin, false);
  });

  test('a blank password means the saved one, for that account only', async () => {
    const { session, log } = setUp();
    await signInRemembered(session);

    assert.equal(session.canUseSavedLogin('p7654321'), false);
    await session.signIn({ username: LOGIN.username, password: '', staySignedIn: true, remember: true });
    assert.deepEqual(log, ['login p1234567/hunter2', 'login p1234567/hunter2']);
    assert.equal(session.hasSavedLogin, true);
  });

  test('signing out forgets it', async () => {
    const world = setUp();
    await signInRemembered(world.session);
    await world.session.signOut();

    assert.equal(world.storage.map.has(Keys.SAVED_LOGIN), false);
    assert.deepEqual(await relaunch(world).restore(), { signedIn: false, expired: false, error: null });
  });
});

describe('launching the app again', () => {
  test('a token under a day old is used as it is', async () => {
    const world = setUp();
    await signInRemembered(world.session);
    world.log.length = 0;

    const next = relaunch(world);
    assert.equal((await next.restore()).signedIn, true);
    assert.equal(next.token, 'token-1');
    assert.equal(next.username, LOGIN.username);
    assert.deepEqual(world.log, []);
  });

  test('an old token is replaced without asking, when the password was remembered', async () => {
    const world = setUp();
    await signInRemembered(world.session);
    age(world.storage, 5 * TOKEN_LIFETIME_MS);

    const next = relaunch(world);
    assert.deepEqual(await next.restore(), { signedIn: true, expired: false, error: null });
    assert.equal(next.token, 'token-2');
    assert.equal(world.storage.map.get(Keys.AUTH_TOKEN), 'token-2', 'the next launch should not sign in again');
  });

  test('an old token without a remembered password asks, as before', async () => {
    const world = setUp();
    await world.session.signIn({ ...LOGIN, staySignedIn: true, remember: false });
    age(world.storage, 5 * TOKEN_LIFETIME_MS);

    assert.deepEqual(await relaunch(world).restore(), { signedIn: false, expired: true, error: null });
  });

  test('being offline does not cost the saved password', async () => {
    const world = setUp();
    await signInRemembered(world.session);
    age(world.storage, 5 * TOKEN_LIFETIME_MS);
    world.control.loginFails = new AppError(ErrorCode.NETWORK, 'offline');

    const next = relaunch(world);
    assert.equal((await next.restore()).error.message, 'offline');
    assert.equal(next.hasSavedLogin, true);

    world.control.loginFails = null;
    assert.equal((await relaunch(world).restore()).signedIn, true);
  });

  test('a password changed at PIA says so', async () => {
    const world = setUp();
    await signInRemembered(world.session);
    age(world.storage, 5 * TOKEN_LIFETIME_MS);
    world.control.loginFails = new AppError(ErrorCode.AUTH, 'no');

    const { signedIn, error } = await relaunch(world).restore();
    assert.equal(signedIn, false);
    assert.match(error.message, /did not accept your saved password/);
  });
});

describe('registering a key', () => {
  const refused = () => httpStatusToError(403, 'denied');

  test('one server refusing does not end the session: another is asked', async () => {
    const { session, log } = setUp({ refuse: ({ cn }) => (cn === 'a' ? refused() : null) });
    await session.signIn({ ...LOGIN, staySignedIn: true, remember: false });
    log.length = 0;

    assert.equal(await session.registerKey({ publicKey: 'x', region: REGION, random: FIRST }), PEER);
    assert.deepEqual(log, ['addKey token-1@a', 'addKey token-1@b']);
    assert.equal(session.token, 'token-1');
  });

  test('a token PIA has ended is replaced when the password was remembered', async () => {
    const { session, log } = setUp({ refuse: ({ token }) => (token === 'token-1' ? refused() : null) });
    await signInRemembered(session);
    log.length = 0;

    assert.equal(await session.registerKey({ publicKey: 'x', region: REGION, random: FIRST }), PEER);
    assert.deepEqual(log, ['addKey token-1@a', 'addKey token-1@b', 'login p1234567/hunter2', 'addKey token-2@b']);
  });

  test('without a remembered password, refusal by two servers is the session ending', async () => {
    const { session } = setUp({ refuse: refused });
    await session.signIn({ ...LOGIN, staySignedIn: true, remember: false });

    await assert.rejects(session.registerKey({ publicKey: 'x', region: REGION, random: FIRST }), { code: ErrorCode.AUTH });
  });

  test('refusal right after signing in is not blamed on the session', async () => {
    const { session, storage } = setUp({ refuse: refused });
    await signInRemembered(session);

    await assert.rejects(session.registerKey({ publicKey: 'x', region: REGION, random: FIRST }), (err) => {
      assert.equal(err.code, ErrorCode.HTTP);
      assert.match(err.message, /still signed in/);
      return true;
    });
    assert.equal(storage.map.get(Keys.AUTH_TOKEN), 'token-2');
  });

  test('an app left open past the token\'s life renews before using it', async () => {
    const { session, log } = setUp();
    await signInRemembered(session);
    session.issuedAt = Date.now() - TOKEN_LIFETIME_MS;
    log.length = 0;

    await session.registerKey({ publicKey: 'x', region: REGION, random: FIRST });
    assert.deepEqual(log, ['login p1234567/hunter2', 'addKey token-2@a']);
  });

  test('a failure that is not a refusal is passed on, once', async () => {
    const { session, log } = setUp({ refuse: () => new AppError(ErrorCode.TLS, 'intercepted') });
    await signInRemembered(session);
    log.length = 0;

    await assert.rejects(session.registerKey({ publicKey: 'x', region: REGION, random: FIRST }), { code: ErrorCode.TLS });
    assert.deepEqual(log, ['addKey token-1@a']);
  });
});

test('being refused the public region list is not a session ending', async () => {
  for (const status of [401, 403]) {
    const http = new HttpClient(async () => ({ exitCode: 0, stdOut: `denied\n${status}`, stdErr: '' }));
    await assert.rejects(new PiaClient(http, () => '/ca').fetchRegions(), { code: ErrorCode.HTTP }, String(status));
  }
});
