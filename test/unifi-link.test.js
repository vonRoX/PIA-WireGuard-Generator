/**
 * Connecting the app to a UniFi console and refreshing its tunnels.
 *
 * The console is a stand-in, but the certificate, the TLS connection and the
 * curl process talking to it are real, and on Windows so are the certificate
 * reader and DPAPI. No PIA server is involved: the session is a fake that hands
 * out a registration.
 */

import { test, describe, before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { CertificateReader } from '../resources/js/core/console-cert.js';
import { AppError, ErrorCode } from '../resources/js/core/errors.js';
import { HttpClient } from '../resources/js/core/http.js';
import { LoginVault } from '../resources/js/core/login-vault.js';
import { Prefs } from '../resources/js/core/prefs.js';
import { UnifiConsole, parseConsoleAddress } from '../resources/js/core/unifi.js';
import { UnifiLink, guessRegion } from '../resources/js/core/unifi-link.js';
import { nodeCrypto } from '../scripts/unifi-sync/crypto.mjs';
import { hasOpenssl, memoryStorage, mintSelfSignedLeaf, shellExec, startTlsServer } from './helpers.js';

const WINDOWS = process.platform === 'win32';
const API_KEY = 'a-local-api-key-1234';
const skip = hasOpenssl() ? false : 'openssl is not on PATH, so no test certificate can be minted';

const REGIONS = [
  { id: 'czech', name: 'Czech Republic', servers: [{ ip: '212.102.39.1', cn: 'prague401' }] },
  { id: 'us_chicago', name: 'US Chicago', servers: [{ ip: '154.21.23.1', cn: 'chicago401' }] },
];
const PEER = { peerIp: '10.99.88.77', serverKey: 'sZ0Ck1FQpjDMkFRZQ2rDBz8xWiXbxHgAqhP9uOnFvj4=', serverIp: '212.102.39.9', serverPort: 1337 };
const key = () => randomBytes(32).toString('base64');

function conf({ endpoint, title = '', dns = '9.9.9.9' }) {
  return `${title}[Interface]\nAddress = 10.1.2.3/32\nPrivateKey = ${key()}\nDNS = ${dns}\n\n[Peer]\nPublicKey = ${key()}\n` +
    `Endpoint = ${endpoint}:1337\nAllowedIPs = 0.0.0.0/0\n`;
}

function fileRow(overrides) {
  return {
    _id: 'aaa111', name: 'Česko — PIA', purpose: 'vpn-client', vpn_type: 'wireguard-client', wireguard_client_mode: 'file',
    ip_subnet: '10.1.2.3/32', wireguard_client_configuration_filename: 'mine.conf', enabled: true,
    wireguard_client_configuration_file: conf({ endpoint: '212.102.39.1' }), ...overrides,
  };
}

describe('what counts as a console address', () => {
  test('a bare address, a name, a port and a pasted URL all work', () => {
    assert.deepEqual(parseConsoleAddress(' 192.168.1.1 '), { host: '192.168.1.1', port: 443 });
    assert.deepEqual(parseConsoleAddress('unifi.local:8443'), { host: 'unifi.local', port: 8443 });
    assert.deepEqual(parseConsoleAddress('https://192.168.1.1/'), { host: '192.168.1.1', port: 443 });
    assert.deepEqual(parseConsoleAddress('[fd00::1]'), { host: '[fd00::1]', port: 443 });
  });

  test('anything carrying more than an address is refused', () => {
    for (const input of ['', '   ', 'http://192.168.1.1', 'https://me:pw@192.168.1.1', '192.168.1.1/network', 'a b',
      'https://192.168.1.1?x=1', '192.168.1.1\n443', 'x'.repeat(300)]) {
      assert.throws(() => parseConsoleAddress(input), (err) => err.code === ErrorCode.INVALID_INPUT, JSON.stringify(input));
    }
  });
});

describe('guessing the region a tunnel is on', () => {
  test('by the server it points at, then the title, then the file name', () => {
    assert.equal(guessRegion(fileRow({}), REGIONS), 'czech');
    assert.equal(guessRegion(fileRow({
      wireguard_client_configuration_file: conf({ endpoint: '1.2.3.4', title: '# Private Internet Access - US Chicago\n' }),
    }), REGIONS), 'us_chicago');
    assert.equal(guessRegion(fileRow({
      wireguard_client_configuration_file: conf({ endpoint: '1.2.3.4' }),
      wireguard_client_configuration_filename: 'PIA-us_chicago.conf',
    }), REGIONS), 'us_chicago');
    assert.equal(guessRegion({ wireguard_client_peer_ip: '154.21.23.1' }, REGIONS), 'us_chicago');
  });

  test('a tunnel that is not PIA\'s is not claimed', () => {
    assert.equal(guessRegion(fileRow({ wireguard_client_configuration_file: conf({ endpoint: '1.2.3.4' }) }), REGIONS), '');
    assert.equal(guessRegion({}, REGIONS), '');
  });
});

describe('a UniFi console, connected for real', { skip }, () => {
  let leaf;
  let server;
  let rows;
  let refuseWrites;
  let dir;
  let storage;
  const pins = [];

  before(async () => {
    dir = mkdtempSync(join(tmpdir(), 'unifi-link-'));
    leaf = mintSelfSignedLeaf('unifi.local');
    server = await startTlsServer(leaf, (req, body) => {
      const ok = (data) => ({ status: 200, body: JSON.stringify({ meta: { rc: 'ok' }, data }) });
      if (req.headers['x-api-key'] !== API_KEY) return { status: 401, body: '<html>Sign in</html>' };
      if (req.url.endsWith('/vpn/connections')) {
        return { status: 200, body: JSON.stringify({ connections: [{ network_id: 'aaa111', status: 'CONNECTING' }] }) };
      }
      if (req.method === 'GET') return ok(rows);
      if (refuseWrites) return { status: 200, body: JSON.stringify({ meta: { rc: 'error', msg: 'api.err.Invalid' }, data: [] }) };
      const stored = JSON.parse(body);
      rows = rows.map((row) => (req.url.endsWith(`/${row._id}`) ? stored : row));
      return ok([stored]);
    });
  });
  after(async () => {
    if (server) await server.close();
    if (leaf) leaf.cleanUp();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });
  beforeEach(() => {
    rows = [
      { _id: 'lan1', name: 'Default', purpose: 'corporate' },
      fileRow({}),
      fileRow({ _id: 'bbb222', name: 'Work', wireguard_client_configuration_file: conf({ endpoint: '1.2.3.4' }) }),
    ];
    refuseWrites = false;
    server.requests.length = 0;
    storage = memoryStorage();
  });

  /** Off Windows, the two PowerShell commands are answered the way PowerShell would. */
  const exec = async (command, options) => {
    if (WINDOWS || !command.includes('powershell.exe')) return shellExec(command, options);
    const ok = (stdOut) => ({ exitCode: 0, stdOut, stdErr: '' });
    if (command.includes('SslStream')) {
      return ok(`${new X509Certificate(leaf.cert).raw.toString('base64')} ${Buffer.from('unifi.local').toString('base64')}`);
    }
    return ok(Buffer.from(Buffer.from(options.stdIn, 'base64').reverse()).toString('base64'));
  };

  function pinFile(pem) {
    const pin = {
      path: join(dir, `${randomBytes(8).toString('hex')}.pem`),
      async materialise() { writeFileSync(this.path, pem, { mode: 0o600 }); return this.path; },
      async cleanUp() { rmSync(this.path, { force: true }); this.gone = true; },
    };
    pins.push(pin);
    return pin;
  }

  function newLink() {
    return new UnifiLink({
      http: new HttpClient(exec, { tolerateUnknownRevocation: WINDOWS }),
      prefs: new Prefs(storage), vault: new LoginVault(exec), reader: new CertificateReader(exec), pinFile,
    });
  }

  async function connected() {
    const link = newLink();
    await link.connect(await link.find(`127.0.0.1:${server.port}`), ` ${API_KEY}\n`);
    return link;
  }

  const session = { registerKey: async ({ publicKey, region }) => { session.asked = { publicKey, region }; return PEER; } };
  const refresh = (link, id = 'aaa111') =>
    link.refresh({ id, region: REGIONS[0], regions: REGIONS, session, crypto: nodeCrypto });

  test('finding a console sends it no request, and shows whose certificate it is', async () => {
    const found = await newLink().find(`127.0.0.1:${server.port}`);
    assert.equal(found.name, 'unifi.local');
    assert.equal(found.fingerprint, new X509Certificate(leaf.cert).fingerprint256);
    assert.equal(server.requests.length, 0);
    assert.equal(storage.map.size, 0, 'nothing is remembered for having looked');
  });

  test('connecting remembers the console, and the key only encrypted', async () => {
    await connected();
    const stored = JSON.stringify([...storage.map]);
    assert.ok(!stored.includes(API_KEY), 'the API key was stored readable');
    assert.ok(!stored.includes(Buffer.from(API_KEY).toString('base64').slice(2, -4)), 'base64 is not encryption');
    assert.deepEqual([...storage.map.keys()].sort(), ['unifiKey', 'unifiLink']);
  });

  test('a key the console refuses is not remembered, and is not mistaken for a PIA sign-out', async () => {
    const link = newLink();
    await assert.rejects(link.connect(await link.find(`127.0.0.1:${server.port}`), 'wrong-key'), (err) => {
      assert.ok(err instanceof AppError);
      assert.notEqual(err.code, ErrorCode.AUTH, 'AUTH would sign the user out of PIA');
      assert.match(err.message, /did not accept that API key/);
      return true;
    });
    assert.equal(link.connected, false);
    assert.equal(storage.map.size, 0);
  });

  test('a key with a space or a line break in it never leaves', async () => {
    const link = newLink();
    const found = await link.find(`127.0.0.1:${server.port}`);
    for (const bad of ['', '  ', 'two words', 'line\nbreak', 'klíč']) {
      await assert.rejects(link.connect(found, bad), (err) => err.code === ErrorCode.INVALID_INPUT);
    }
    assert.equal(server.requests.length, 0);
  });

  test('the next launch picks up where this one left off, regions included', async () => {
    const first = await connected();
    await first.chooseRegion('aaa111', 'us_chicago');

    const link = newLink();
    assert.equal(await link.restore(), true);
    const tunnels = await link.tunnels(REGIONS);
    assert.deepEqual(tunnels.map(({ id, name, status, regionId, problem }) => ({ id, name, status, regionId, problem })), [
      { id: 'aaa111', name: 'Česko — PIA', status: 'CONNECTING', regionId: 'us_chicago', problem: '' },
      { id: 'bbb222', name: 'Work', status: '', regionId: '', problem: '' },
    ]);
  });

  test('choosing to leave a tunnel alone sticks, even one that is recognised', async () => {
    const link = await connected();
    await link.chooseRegion('aaa111', '');
    assert.equal((await link.tunnels(REGIONS))[0].regionId, '');
  });

  test('a refresh writes the new key and address, and nothing else', async () => {
    const link = await connected();
    const before = structuredClone(rows[1]);
    await refresh(link);

    const [write, ...more] = server.requests.filter((request) => request.method === 'PUT');
    assert.equal(more.length, 0);
    assert.match(write.url, /\/rest\/networkconf\/aaa111$/);

    const sent = JSON.parse(write.body);
    const file = sent.wireguard_client_configuration_file;
    assert.equal(sent.ip_subnet, '10.99.88.77/32');
    assert.match(file, /Endpoint = 212\.102\.39\.9:1337/);
    assert.match(file, /DNS = 9\.9\.9\.9/, 'the resolver its owner chose is kept');
    assert.equal(sent.name, 'Česko — PIA');
    assert.deepEqual({ ...sent, ip_subnet: 0, wireguard_client_configuration_file: 0 },
      { ...before, ip_subnet: 0, wireguard_client_configuration_file: 0 });

    const privateKey = /PrivateKey = (\S+)/.exec(file)[1];
    const publicKey = nodeCrypto.scalarMultBase(new Uint8Array(Buffer.from(privateKey, 'base64')));
    assert.equal(Buffer.from(publicKey).toString('base64'), session.asked.publicKey,
      'the key PIA was given must belong to the key UniFi was given');
  });

  test('a console that says no with a 200 is a failure', async () => {
    const link = await connected();
    refuseWrites = true;
    await assert.rejects(refresh(link), (err) => err.code === ErrorCode.HTTP && /api\.err\.Invalid/.test(err.detail));
  });

  test('a tunnel deleted in UniFi, or one that is no tunnel, is not written', async () => {
    const link = await connected();
    for (const id of ['gone', 'lan1']) await assert.rejects(refresh(link, id), /no longer in UniFi/);
    assert.equal(server.requests.filter((request) => request.method === 'PUT').length, 0);
  });

  test('a name damaged on the way in is not saved back damaged', async () => {
    const gateway = new UnifiConsole({ http: { sendExpectingAnyStatus: () => assert.fail('it was sent') } });
    await assert.rejects(gateway.updateNetwork('aaa111', { name: '\uFFFDesko' }), /left untouched/);
  });

  test('another console at the same address gets nothing, not even the key', async () => {
    const link = await connected();
    const impostor = mintSelfSignedLeaf('unifi.local');
    const rogue = await startTlsServer(impostor, () => ({ status: 200, body: '{}' }));
    try {
      link.saved = { ...link.saved, port: rogue.port };
      link.gateway = null;
      await assert.rejects(link.tunnels(REGIONS), (err) => {
        assert.equal(err.code, ErrorCode.TLS);
        assert.match(err.message, /not the UniFi console you connected to before/);
        assert.doesNotMatch(err.message, /Private Internet Access/);
        return true;
      });
      assert.equal(rogue.requests.length, 0);
    } finally {
      await rogue.close();
      impostor.cleanUp();
    }
  });

  test('a first connection that cannot be verified sends no key, and does not talk of a console from before', async () => {
    const link = newLink();
    const found = await link.find(`127.0.0.1:${server.port}`);
    const other = mintSelfSignedLeaf('unifi.local');
    try {
      await assert.rejects(link.connect({ ...found, pem: other.cert }, API_KEY), (err) => {
        assert.equal(err.code, ErrorCode.TLS);
        assert.match(err.message, /the key was not sent/);
        assert.doesNotMatch(err.message, /before/);
        return true;
      });
    } finally {
      other.cleanUp();
    }
    assert.equal(server.requests.length, 0);
    assert.equal(storage.map.size, 0);
  });

  test('swapping the remembered certificate does not get the key opened for it', async () => {
    await connected();
    server.requests.length = 0;
    const impostor = mintSelfSignedLeaf('unifi.local');
    const saved = JSON.parse(storage.map.get('unifiLink'));
    storage.map.set('unifiLink', JSON.stringify({
      ...saved, pem: impostor.cert, fingerprint: new X509Certificate(impostor.cert).fingerprint256,
    }));
    impostor.cleanUp();

    const link = newLink();
    await link.restore();
    await assert.rejects(link.tunnels(REGIONS), (err) => err.code === ErrorCode.STORAGE);
    assert.equal(server.requests.length, 0);
  });

  test('disconnecting leaves nothing behind', async () => {
    const link = await connected();
    await link.disconnect();
    assert.equal(link.connected, false);
    assert.equal(storage.map.size, 0);
    assert.ok(pins.at(-1).gone, 'the certificate file is still in the temp folder');
  });

  test('half a saved connection is treated as none', async () => {
    for (const broken of ['', '{', 'null', '{"host":"192.168.1.1"}']) {
      storage.map.set('unifiLink', broken);
      assert.equal(await newLink().restore(), false);
    }
  });
});
