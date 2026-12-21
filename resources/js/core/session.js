/**
 * Who is signed in to PIA, and what it takes to keep it that way.
 *
 * PIA's token lasts a day and there is no refresh call, so "stay signed in"
 * alone means "until tomorrow". When the user has also saved their password,
 * this signs in again for them: at launch, before using a token that has run
 * out, and when PIA turns a token down.
 *
 * It also decides what a refusal means. Keys are registered with one VPN server
 * at a time, and one server answering 401 is not PIA ending the session — the
 * app used to treat it that way and throw a good sign-in away.
 */

import { AppError, ErrorCode } from './errors.js';
import { isTokenExpired } from './pia.js';
import { pickServer } from './serverlist.js';

export class Session {
  /**
   * @param {object} deps
   * @param {import('./pia.js').PiaClient} deps.pia
   * @param {import('./prefs.js').Prefs} deps.prefs
   * @param {import('./login-vault.js').LoginVault|null} [deps.vault] absent where the
   *        platform has nowhere safe to keep a password
   */
  constructor({ pia, prefs, vault = null }) {
    this.pia = pia;
    this.prefs = prefs;
    this.vault = vault;

    /** In memory for the session; only written to disk on request. */
    this.token = '';
    this.issuedAt = 0;
    this.username = '';
    this.hasSavedLogin = false;
  }

  /** Whether this computer can keep a password safely at all. */
  get canRemember() {
    return this.vault !== null;
  }

  /**
   * Pick up where the last run left off.
   *
   * @returns {Promise<{signedIn: boolean, expired: boolean, error: AppError|null}>}
   *          `expired` when a stored token had run out and nothing could replace it;
   *          `error` when replacing it was tried and failed
   */
  async restore() {
    this.username = await this.prefs.getUsername();
    this.hasSavedLogin = this.canRemember && (await this.prefs.getSavedLogin()) !== '';

    const issuedAt = await this.prefs.getTokenIssuedAt();
    const stored = await this.prefs.getToken(isTokenExpired);
    if (stored && stored.token) {
      this.token = stored.token;
      this.issuedAt = issuedAt;
      return { signedIn: true, expired: false, error: null };
    }

    if (this.hasSavedLogin) {
      try {
        await this.renew();
        return { signedIn: true, expired: false, error: null };
      } catch (err) {
        if (!(err instanceof AppError)) throw err;
        return { signedIn: false, expired: false, error: err };
      }
    }

    return { signedIn: false, expired: Boolean(stored && stored.expired), error: null };
  }

  /** @param {string} username */
  canUseSavedLogin(username) {
    return this.hasSavedLogin && username === this.username;
  }

  /**
   * @param {object} input
   * @param {string} input.username
   * @param {string} input.password empty to use the saved one, where {@link canUseSavedLogin} allows it
   * @param {boolean} input.staySignedIn
   * @param {boolean} input.remember
   * @returns {Promise<{warning: AppError|null}>} `warning` when the sign-in worked but the
   *          password could not be saved
   */
  async signIn({ username, password, staySignedIn, remember }) {
    const secret = password || (this.canUseSavedLogin(username) ? (await this.openSavedLogin()).password : '');

    this.token = await this.pia.login(username, secret);
    this.issuedAt = Date.now();
    this.username = username;

    await this.prefs.setUsername(username);
    await this.prefs.setStaySignedIn(staySignedIn);
    if (staySignedIn) await this.prefs.setToken(this.token, this.issuedAt);

    // Whatever was saved before may belong to another account or an old password.
    await this.prefs.setSavedLogin('');
    this.hasSavedLogin = false;
    if (!staySignedIn || !remember || !this.canRemember) return { warning: null };

    try {
      await this.prefs.setSavedLogin(await this.vault.seal({ username, password: secret }));
      this.hasSavedLogin = true;
      return { warning: null };
    } catch (err) {
      if (!(err instanceof AppError)) throw err;
      return { warning: err };
    }
  }

  /** Replace the token using the saved password. */
  async renew() {
    const login = await this.openSavedLogin();

    try {
      this.token = await this.pia.login(login.username, login.password);
    } catch (err) {
      if (err instanceof AppError && err.code === ErrorCode.AUTH) {
        throw new AppError(ErrorCode.AUTH,
          'PIA did not accept your saved password. If you have changed it, sign in with the new one.',
          { detail: err.detail });
      }
      throw err;
    }

    this.issuedAt = Date.now();
    this.username = login.username;
    await this.prefs.setToken(this.token, this.issuedAt);
  }

  async openSavedLogin() {
    return this.vault.open(await this.prefs.getSavedLogin());
  }

  /**
   * Register a key with a server in this region, getting past a refusal that
   * signing in again, or another server, would cure.
   *
   * An `AUTH` error from here means the session really is over. Anything else
   * leaves it standing.
   *
   * @param {object} input
   * @param {string} input.publicKey base64
   * @param {import('./serverlist.js').Region} input.region
   * @param {() => number} [input.random]
   * @returns {ReturnType<import('./pia.js').PiaClient['addKey']>}
   */
  async registerKey({ publicKey, region, random }) {
    if (this.hasSavedLogin && (!this.token || isTokenExpired(this.issuedAt))) await this.renew();

    let server = pickServer(region, random);
    const attempt = async () => {
      try {
        return { peer: await this.pia.addKey({ token: this.token, publicKey, server }), refusal: null };
      } catch (err) {
        if (err instanceof AppError && err.code === ErrorCode.AUTH) return { peer: null, refusal: err };
        throw err;
      }
    };

    let result = await attempt();
    if (result.peer) return result.peer;

    const others = region.servers.filter((candidate) => candidate !== server);
    if (others.length > 0) {
      server = pickServer({ ...region, servers: others }, random);
      result = await attempt();
      if (result.peer) return result.peer;
    }

    if (!this.hasSavedLogin) throw result.refusal;

    await this.renew();
    result = await attempt();
    if (result.peer) return result.peer;

    // Refused straight after a successful sign-in, so the session is not at fault.
    throw new AppError(ErrorCode.HTTP,
      'The servers in this region refused the request, although PIA just accepted your sign-in. ' +
      'You are still signed in: try again in a minute, or pick another region.',
      { detail: result.refusal.detail });
  }

  /** Drop a token PIA no longer accepts. A saved password stays; it is what replaces the token. */
  async expire() {
    this.token = '';
    this.issuedAt = 0;
    await this.prefs.clearToken();
  }

  /** Forget the account on this computer, the saved password included. */
  async signOut() {
    this.token = '';
    this.issuedAt = 0;
    this.hasSavedLogin = false;
    await this.prefs.signOut();
  }
}
