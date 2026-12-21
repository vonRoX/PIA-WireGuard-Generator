/**
 * The connection between this app and someone's UniFi console: setting it up,
 * remembering it, and giving its tunnels new keys.
 *
 * Setting up is two steps, because the user has to see which console answered
 * before a key is sent to it. What is remembered is split the same way. The
 * address, the certificate and the chosen regions are no secret. The API key is
 * kept only as DPAPI ciphertext, sealed together with the fingerprint of the
 * console it belongs to: if the remembered certificate is swapped for another,
 * the key does not open for it.
 */

import { AppError, ErrorCode } from './errors.js';
import { DEFAULT_DNS } from './dns.js';
import { applyTunnel, assessTunnel, prepareTunnel } from './unifi-sync.js';
import { UnifiConsole, parseConsoleAddress } from './unifi.js';
import { configFileName, parseConfig } from './wireguard.js';

/**
 * @typedef {object} Tunnel a WireGuard VPN Client on the console
 * @property {string} id
 * @property {string} name
 * @property {string} status   as the gateway reports it, '' when unknown
 * @property {string} regionId the PIA region to refresh it with; '' leaves it alone
 * @property {string} problem  why it cannot be refreshed, '' when it can
 */

export class UnifiLink {
  /**
   * @param {object} deps
   * @param {import('./http.js').HttpClient} deps.http
   * @param {import('./prefs.js').Prefs} deps.prefs
   * @param {import('./login-vault.js').LoginVault} deps.vault
   * @param {import('./console-cert.js').CertificateReader} deps.reader
   * @param {(pem: string) => {materialise: () => Promise<string>, cleanUp: () => Promise<void>}} deps.pinFile
   */
  constructor({ http, prefs, vault, reader, pinFile }) {
    this.http = http;
    this.prefs = prefs;
    this.vault = vault;
    this.reader = reader;
    this.pinFile = pinFile;

    /** @type {{host: string, port: number, name: string, pem: string, fingerprint: string, regions: Record<string,string>}|null} */
    this.saved = null;
    /** @type {UnifiConsole|null} */
    this.gateway = null;
    this.pin = null;
  }

  get connected() {
    return this.saved !== null;
  }

  /** Read back what an earlier run remembered. The key stays sealed until it is needed. */
  async restore() {
    this.saved = await this.prefs.getUnifiLink();
    return this.connected;
  }

  /**
   * Step one: who is at this address? Sends nothing but a TLS greeting.
   *
   * @param {string} address
   */
  async find(address) {
    const { host, port } = parseConsoleAddress(address);
    return { host, port, ...(await this.reader.read({ host, port })) };
  }

  /**
   * Step two: the user has confirmed the console and supplied a key. Nothing is
   * remembered until the key has worked.
   *
   * @param {Awaited<ReturnType<UnifiLink['find']>>} found
   * @param {string} apiKey
   */
  async connect(found, apiKey) {
    const key = String(apiKey || '').trim();
    if (!/^[\x21-\x7E]+$/.test(key)) {
      throw new AppError(ErrorCode.INVALID_INPUT, 'Paste the API key from UniFi. It has no spaces in it.');
    }

    const gateway = await this.open(found, key);
    try {
      await gateway.listNetworks();
    } catch (err) {
      if (!(err instanceof AppError) || err.code !== ErrorCode.TLS) throw err;
      // Nothing to compare with yet, so "not the one from before" would make no sense.
      throw new AppError(ErrorCode.TLS,
        'The certificate of this console could not be verified, so the key was not sent. For now this works only with ' +
        'the certificate a console comes with, not with one you installed yourself.', { cause: err, detail: err.detail });
    }

    let sealed;
    try {
      sealed = await this.vault.seal({ username: found.fingerprint, password: key });
    } catch (err) {
      throw new AppError(ErrorCode.STORAGE, 'Windows could not encrypt the API key, so it was not saved.', {
        cause: err, detail: err instanceof AppError ? err.detail : '',
      });
    }

    const { host, port, name, pem, fingerprint } = found;
    this.saved = { host, port, name, pem, fingerprint, regions: {} };
    this.gateway = gateway;
    await this.prefs.setUnifiKey(sealed);
    await this.prefs.setUnifiLink(this.saved);
  }

  /** @returns {Promise<UnifiConsole>} */
  async client() {
    if (this.gateway) return this.gateway;

    const refused = (cause) => new AppError(ErrorCode.STORAGE,
      'Your saved UniFi key could not be opened. It only works for the Windows account and computer that saved it. ' +
      'Disconnect, then connect UniFi again.', { cause, detail: cause instanceof AppError ? cause.detail : '' });

    let login;
    try {
      login = await this.vault.open(await this.prefs.getUnifiKey());
    } catch (err) {
      throw refused(err);
    }
    if (login.username !== this.saved.fingerprint) throw refused();

    this.gateway = await this.open(this.saved, login.password);
    return this.gateway;
  }

  async open({ host, port, name, pem }, apiKey) {
    await this.cleanUp();
    this.pin = this.pinFile(pem);
    return new UnifiConsole({
      http: this.http, host, port, name, caCertPath: await this.pin.materialise(), apiKey,
    });
  }

  /**
   * @param {import('./serverlist.js').Region[]} regions
   * @returns {Promise<Tunnel[]>}
   */
  async tunnels(regions) {
    const gateway = await this.client();
    const rows = (await gateway.listNetworks()).filter(isWireGuardClient);

    // The status is a nicety; the tunnels can be refreshed without it.
    const status = await gateway.vpnStatus().catch(() => new Map());

    return rows.map((row) => {
      const chosen = this.saved.regions[row._id];
      const known = regions.some((region) => region.id === chosen);
      return {
        id: row._id,
        name: String(row.name || 'Unnamed'),
        status: status.get(row._id) || '',
        regionId: known || chosen === '' ? chosen : guessRegion(row, regions),
        problem: problemWith(row),
      };
    });
  }

  /**
   * @param {string} id
   * @param {string} regionId '' to leave this tunnel alone
   */
  async chooseRegion(id, regionId) {
    this.saved.regions = { ...this.saved.regions, [id]: regionId };
    await this.prefs.setUnifiLink(this.saved);
  }

  /**
   * Give one tunnel a new key: register it with PIA, then write it to UniFi.
   *
   * @param {object} input
   * @param {string} input.id
   * @param {import('./serverlist.js').Region} input.region
   * @param {import('./serverlist.js').Region[]} input.regions
   * @param {import('./session.js').Session} input.session
   * @param {import('./wireguard.js').CryptoProvider} input.crypto
   */
  async refresh({ id, region, regions, session, crypto }) {
    const gateway = await this.client();

    // Read again rather than reusing the list on screen: the whole row is
    // written back, and it may have been edited in UniFi since.
    const entry = (await gateway.listNetworks()).find((row) => isWireGuardClient(row) && row._id === id);
    if (!entry) {
      throw new AppError(ErrorCode.INVALID_INPUT, 'This tunnel is no longer in UniFi.');
    }

    const { next } = await prepareTunnel({
      // The session knows how to get past a server that refuses, or a token that ran out.
      pia: { addKey: ({ publicKey }) => session.registerKey({ publicKey, region }) },
      token: '',
      regions,
      crypto,
      tunnel: { network: entry.name, region: region.id, dns: DEFAULT_DNS },
      entry,
    });
    await applyTunnel({ unifi: gateway, entry, next });
  }

  /** @returns {Promise<Map<string,string>>} */
  async status() {
    return (await this.client()).vpnStatus();
  }

  /** Forget the console and its key. The key itself stays valid until it is deleted in UniFi. */
  async disconnect() {
    this.saved = null;
    this.gateway = null;
    await this.prefs.clearUnifi();
    await this.cleanUp();
  }

  /** Remove the temporary copy of the certificate that curl reads. */
  async cleanUp() {
    if (this.pin) await this.pin.cleanUp();
    this.pin = null;
  }
}

function isWireGuardClient(row) {
  return Boolean(row) && row.purpose === 'vpn-client' && row.vpn_type === 'wireguard-client';
}

function problemWith(row) {
  try {
    assessTunnel(row);
    return '';
  } catch (err) {
    return err instanceof AppError ? err.message : 'This tunnel could not be read.';
  }
}

/**
 * Which PIA region a tunnel is on, so a first-time user does not have to say.
 *
 * A tunnel nothing matches gets no region and is therefore left alone: it may
 * belong to another VPN provider, and refreshing it would overwrite that.
 *
 * @param {object} row
 * @param {import('./serverlist.js').Region[]} regions
 * @returns {string} a region id, or ''
 */
export function guessRegion(row, regions) {
  const file = String(row.wireguard_client_configuration_file || '');
  const endpoint = file
    ? String((parseConfig(file).peers[0] || {}).endpoint || '').replace(/:\d+$/, '')
    : row.wireguard_client_peer_ip;
  const [, title] = /^#\s*Private Internet Access - (.+?)\s*$/m.exec(file) || [];

  const match =
    regions.find((region) => region.servers.some((server) => server.ip === endpoint)) ||
    regions.find((region) => region.name === title) ||
    regions.find((region) => configFileName(region.id) === row.wireguard_client_configuration_filename);
  return match ? match.id : '';
}
