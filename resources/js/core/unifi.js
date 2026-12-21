/**
 * The app's client for one UniFi console.
 *
 * It signs in with an API key made on the console, never with a password: a key
 * works on accounts that use two-factor sign-in, can be revoked on its own, and
 * needs no session. Measured on a UCG Ultra, a request carrying one is given no
 * cookie and needs none to write, which matters because this app's curl layer
 * cannot see response headers.
 *
 * `scripts/unifi-sync/unifi.mjs` is the command-line counterpart, over
 * `node:https`. Both serve the `listNetworks`/`updateNetwork` pair that
 * `./unifi-sync.js` works against.
 */

import { AppError, ErrorCode } from './errors.js';

const SITE = 'default';

/**
 * Turn what someone types as a console address into a host and a port.
 *
 * Anything beyond that — a path, credentials, another scheme — is refused rather
 * than ignored, because every later request is built from the result.
 *
 * @param {string} input e.g. `192.168.1.1` or `https://unifi.local:8443`
 * @returns {{host: string, port: number}} `host` keeps the brackets of an IPv6 address
 */
export function parseConsoleAddress(input) {
  const text = String(input || '').trim();
  const refuse = () => new AppError(ErrorCode.INVALID_INPUT,
    'Enter the address you open UniFi at, for example 192.168.1.1.');

  if (!text || text.length > 255 || /[\s\\?#@]/.test(text)) throw refuse();

  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    throw refuse();
  }
  if (url.protocol !== 'https:' || !url.hostname || url.pathname !== '/') throw refuse();

  return { host: url.hostname, port: url.port ? Number(url.port) : 443 };
}

export class UnifiConsole {
  /**
   * @param {object} options
   * @param {import('./http.js').HttpClient} options.http
   * @param {string} options.host       where to connect
   * @param {number} options.port
   * @param {string} options.name       the name in the pinned certificate
   * @param {string} options.caCertPath the pinned certificate, as the only one accepted
   * @param {string} options.apiKey
   */
  constructor({ http, host, port, name, caCertPath, apiKey }) {
    this.http = http;
    this.host = host;
    this.port = port;
    this.name = name;
    this.caCertPath = caCertPath;
    this.apiKey = apiKey;
  }

  /** @returns {Promise<object[]>} every network row on the site, VPN Clients among them */
  async listNetworks() {
    const { data } = await this.call('GET', `/api/s/${SITE}/rest/networkconf`);
    if (!Array.isArray(data)) throw unexpected('the network list is not a list');
    return data;
  }

  /**
   * Replace one network row. The gateway restarts that tunnel on save.
   *
   * @param {string} id
   * @param {object} entry the complete row
   * @returns {Promise<object>} the row as stored
   */
  async updateNetwork(id, entry) {
    if (!/^[A-Za-z0-9]+$/.test(String(id))) throw unexpected('the network id is not a plain identifier');

    // Neutralino swaps any byte it cannot decode for U+FFFD. The whole row goes
    // back, so a name damaged on the way in would be saved damaged.
    const body = JSON.stringify(entry);
    if (body.includes('\uFFFD')) {
      throw new AppError(ErrorCode.PROTOCOL,
        'This tunnel has text that did not survive being read from UniFi, so it was left untouched. ' +
        'Rename it using plain letters and try again.');
    }

    const { data } = await this.call('PUT', `/api/s/${SITE}/rest/networkconf/${id}`, body);
    return Array.isArray(data) ? data[0] : data;
  }

  /**
   * What the gateway says about each VPN Client, by row id: `CONNECTED`,
   * `CONNECTING`, …
   *
   * @returns {Promise<Map<string, string>>}
   */
  async vpnStatus() {
    const { connections } = await this.call('GET', `/v2/api/site/${SITE}/vpn/connections`);
    return new Map((Array.isArray(connections) ? connections : [])
      .filter((entry) => entry && typeof entry.network_id === 'string')
      .map((entry) => [entry.network_id, String(entry.status || '')]));
  }

  /**
   * @param {'GET'|'PUT'} method
   * @param {string} path below the Network application
   * @param {string} [body]
   * @returns {Promise<any>} the parsed answer to a request the console accepted
   */
  async call(method, path, body) {
    let response;
    try {
      response = await this.http.sendExpectingAnyStatus({
        method,
        url: `https://${this.name}:${this.port}/proxy/network${path}`,
        headers: {
          accept: 'application/json',
          'x-api-key': this.apiKey,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        body,
        caCertPath: this.caCertPath,
        connectTo: { host: this.name, port: this.port, toHost: this.host, toPort: this.port },
        noProxy: true,
        connectTimeoutSeconds: 8,
        maxTimeSeconds: 30,
      });
    } catch (err) {
      throw aboutTheConsole(err);
    }

    const { status } = response;
    if (status === 401 || status === 403) {
      throw new AppError(ErrorCode.HTTP,
        'UniFi did not accept that API key. It has to be made on the console itself, by an administrator — ' +
        'a key from unifi.ui.com does not work here.', { detail: `HTTP ${status} ${method} ${path}` });
    }

    let answer = null;
    try {
      answer = JSON.parse(response.body);
    } catch {
      // Handled below: a page where JSON belongs is as unusable as an empty answer.
    }

    // `meta.rc` is where the console says no while answering 200.
    const rc = answer && answer.meta ? answer.meta.rc : 'ok';
    if (status < 200 || status >= 300 || rc !== 'ok') {
      const reason = answer && answer.meta && typeof answer.meta.msg === 'string' ? `: ${answer.meta.msg}` : '';
      throw new AppError(ErrorCode.HTTP, 'UniFi refused the request.', {
        detail: `HTTP ${status} ${method} ${path}${reason}`,
      });
    }
    if (!answer || typeof answer !== 'object') throw unexpected(`HTTP ${status} ${method} ${path} was not JSON`);
    return answer;
  }
}

/** curl's failures are worded for PIA; reword the ones a console causes. */
function aboutTheConsole(err) {
  if (!(err instanceof AppError)) return err;
  if (err.code === ErrorCode.TLS) {
    return new AppError(ErrorCode.TLS,
      'This is not the UniFi console you connected to before, so nothing was sent to it. If you replaced or reset ' +
      'the console, disconnect and connect it again. If you did not, something may be intercepting the connection.',
      { cause: err, detail: err.detail });
  }
  if (err.code === ErrorCode.NETWORK || err.code === ErrorCode.TIMEOUT) {
    return new AppError(err.code,
      'Could not reach UniFi. Check that this computer is on the same network as your console, and that it is switched on.',
      { cause: err, detail: err.detail });
  }
  return err;
}

function unexpected(detail) {
  return new AppError(ErrorCode.PROTOCOL, 'UniFi answered in a way this app does not understand.', { detail });
}
