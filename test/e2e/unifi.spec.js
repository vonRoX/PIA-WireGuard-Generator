/**
 * Connecting a UniFi console and updating its tunnels, the way someone does it
 * for the first time.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { CONSOLE_ALT_NAMES } from '../helpers.js';
import { test, expect, signIn, curlOk, curlStatus, curlFails, serverListBody, SERVER_LIST } from './fixtures.js';

const API_KEY = 'a-local-api-key-1234';
const KEY = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=';

const REGIONS = serverListBody({
  ...SERVER_LIST,
  regions: SERVER_LIST.regions.map((region, index) => (region.servers.wg
    ? { ...region, servers: { wg: [{ ip: `193.176.86.${index + 1}`, cn: `${region.id}-401` }] } }
    : region)),
});

const conf = (ip) => `[Interface]\nAddress = 10.1.2.3/32\nPrivateKey = ${KEY}\nDNS = 10.0.0.243\n\n[Peer]\nPublicKey = ${KEY}\nEndpoint = ${ip}:1337\n`;
const tunnel = (id, name, ip) => ({
  _id: id, name, purpose: 'vpn-client', vpn_type: 'wireguard-client', wireguard_client_mode: 'file',
  ip_subnet: '10.1.2.3/32', wireguard_client_configuration_file: conf(ip),
});
const networks = (...rows) => curlOk({ meta: { rc: 'ok' }, data: rows });
const status = (...states) => curlOk({ connections: states.map(([id, state]) => ({ network_id: id, status: state })) });

const BERLIN = tunnel('aaa111', 'Berlin', '193.176.86.1');
const WORK = tunnel('bbb222', 'Work VPN', '1.2.3.4');

let certificate;
test.beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), 'unifi-e2e-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'),
    '-days', '2', '-subj', '/CN=unifi.local', '-addext', `subjectAltName=${CONSOLE_ALT_NAMES}`], { stdio: 'pipe' });
  const der = readFileSync(join(dir, 'c'), 'utf8').replace(/-----[^-]+-----|\s/g, '');
  certificate = { exitCode: 0, stdOut: der, stdErr: '' };
  rmSync(dir, { recursive: true, force: true });
});

const windows = (responses = {}) => ({
  os: 'Windows',
  responses: {
    serverList: curlOk(REGIONS),
    certificate,
    unifiNetworks: networks({ _id: 'lan', name: 'Default', purpose: 'corporate' }, BERLIN, WORK),
    unifiStatus: [status(['aaa111', 'CONNECTING'], ['bbb222', 'CONNECTED']), status(['aaa111', 'CONNECTED'], ['bbb222', 'CONNECTED'])],
    unifiWrite: curlOk({ meta: { rc: 'ok' }, data: [] }),
    ...responses,
  },
});

async function connect(page) {
  await page.getByRole('button', { name: 'UniFi tunnels' }).click();
  await page.getByRole('button', { name: 'Find my console' }).click();
  await expect(page.locator('#unifi-found')).toContainText('unifi.local');
  await page.getByLabel('API key').fill(API_KEY);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect(page.locator('#unifi-ready')).toBeVisible();
}

const requests = (page) => page.evaluate(() => window.__CALLS__.exec);
const writes = async (page) => (await requests(page)).filter((call) => (call.stdIn || '').includes('request = "PUT"'));

test.describe('UniFi', () => {
  test('from nothing to an updated tunnel', async ({ page, boot }) => {
    await boot(windows());
    await signIn(page);
    await connect(page);

    // The PIA tunnel is recognised; the one from someone else is left alone.
    await expect(page.getByLabel('Berlin')).toHaveValue('de-berlin');
    await expect(page.getByLabel('Work VPN')).toHaveValue('');
    await expect(page.locator('.tunnel').first()).toContainText('Not connected');

    await page.getByRole('button', { name: 'Update UniFi' }).click();
    await expect(page.locator('#unifi-alert')).toContainText('updated and connected');
    await expect(page.locator('.tunnel').first().locator('.tunnel__status')).toHaveText('Connected');

    const sent = await writes(page);
    expect(sent).toHaveLength(1);
    expect(sent[0].stdIn).toContain('/networkconf/aaa111');
  });

  test('the key is sent only after the console was confirmed, never on a command line, and is stored encrypted', async ({ page, boot }) => {
    await boot(windows());
    await signIn(page);
    await page.getByRole('button', { name: 'UniFi tunnels' }).click();
    await page.getByRole('button', { name: 'Find my console' }).click();
    await expect(page.locator('#unifi-found')).toBeVisible();

    const early = await requests(page);
    expect(early.filter((call) => (call.stdIn || '').includes('networkconf'))).toHaveLength(0);

    await page.getByLabel('API key').fill(API_KEY);
    await page.getByRole('button', { name: 'Connect', exact: true }).click();
    await expect(page.locator('#unifi-ready')).toBeVisible();
    await expect(page.locator('#unifi-key')).toHaveValue('');

    for (const call of await requests(page)) expect(call.command).not.toContain(API_KEY);
    const stored = await page.evaluate(() => JSON.stringify([...window.__STORAGE__]));
    expect(stored).toContain('unifiKey');
    expect(stored).not.toContain(API_KEY);
  });

  test('once connected, the app opens on the button', async ({ page, boot }) => {
    await boot(windows());
    await signIn(page);
    await connect(page);
    const storage = await page.evaluate(() => Object.fromEntries(window.__STORAGE__));

    const again = await page.context().newPage();
    await again.addInitScript((value) => { window.__FIXTURES__ = value; }, {
      ...windows(), storage, responses: { token: curlOk({ token: 't' }), ...windows().responses },
    });
    const stub = readFileSync(new URL('./neutralino-stub.js', import.meta.url), 'utf8');
    await again.route('**/js/neutralino.js', (route) => route.fulfill({ contentType: 'text/javascript', body: stub }));
    await again.goto('/index.html');
    await again.getByLabel('Password', { exact: true }).fill('correct horse');
    await again.getByRole('button', { name: 'Sign in' }).click();

    await expect(again.getByRole('button', { name: 'Update UniFi' })).toBeEnabled();
    await again.getByRole('button', { name: 'Make a .conf file' }).click();
    await expect(again.locator('#view-config')).toHaveClass(/is-active/);
  });

  test('a rejected key says where to make one, and keeps the PIA sign-in', async ({ page, boot }) => {
    await boot(windows({ unifiNetworks: curlStatus(401, '<html></html>') }));
    await signIn(page);
    await page.getByRole('button', { name: 'UniFi tunnels' }).click();
    await page.getByRole('button', { name: 'Find my console' }).click();
    await page.getByLabel('API key').fill('wrong');
    await page.getByRole('button', { name: 'Connect', exact: true }).click();

    await expect(page.locator('#unifi-alert')).toContainText('a key from unifi.ui.com does not work here');
    await expect(page.locator('#view-unifi')).toHaveClass(/is-active/);
    expect(await page.evaluate(() => window.__STORAGE__.has('unifiKey'))).toBe(false);
  });

  test('a message is on screen even in the smallest window', async ({ page, boot }) => {
    await page.setViewportSize({ width: 480, height: 620 });
    await boot(windows());
    await signIn(page);
    await page.getByRole('button', { name: 'UniFi tunnels' }).click();
    await page.getByRole('button', { name: 'Find my console' }).click();
    await page.getByRole('button', { name: 'Connect', exact: true }).click();

    await expect(page.locator('#unifi-alert')).toContainText('Paste the API key');
    await expect(page.locator('#unifi-alert')).toBeInViewport({ ratio: 1 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });

  test('nobody at that address is a message, not a dead end', async ({ page, boot }) => {
    await boot(windows({ certificate: { exitCode: 1, stdOut: '', stdErr: '' } }));
    await signIn(page);
    await page.getByRole('button', { name: 'UniFi tunnels' }).click();
    await page.getByRole('button', { name: 'Find my console' }).click();
    await expect(page.locator('#unifi-alert')).toContainText('No UniFi console answered');
    await expect(page.getByRole('button', { name: 'Find my console' })).toBeEnabled();
  });

  test('with no recognised tunnel there is nothing to press until a region is chosen', async ({ page, boot }) => {
    await boot(windows({ unifiNetworks: networks(WORK) }));
    await signIn(page);
    await connect(page);
    const button = page.getByRole('button', { name: 'Update UniFi' });
    await expect(button).toBeDisabled();
    await page.getByLabel('Work VPN').selectOption('nl-amsterdam');
    await expect(button).toBeEnabled();
  });

  test('a console without tunnels explains how to add the first one', async ({ page, boot }) => {
    await boot(windows({ unifiNetworks: networks() }));
    await signIn(page);
    await connect(page);
    await expect(page.locator('#unifi-alert')).toContainText('no WireGuard tunnels in UniFi yet');
    await expect(page.getByRole('button', { name: 'Update UniFi' })).toBeHidden();
  });

  test('one tunnel failing is reported next to it, and the others still update', async ({ page, boot }) => {
    const amsterdam = tunnel('ccc333', 'Amsterdam', '193.176.86.2');
    await boot(windows({
      unifiNetworks: networks(BERLIN, amsterdam),
      unifiStatus: status(['aaa111', 'CONNECTED'], ['ccc333', 'CONNECTED']),
      unifiWrite: [curlFails(28, 'curl: (28) timed out'), curlOk({ meta: { rc: 'ok' }, data: [] })],
    }));
    await signIn(page);
    await connect(page);
    await page.getByRole('button', { name: 'Update UniFi' }).click();

    await expect(page.locator('#unifi-alert')).toContainText('1 of 2 tunnels were updated');
    await expect(page.locator('.tunnel').first()).toContainText('Could not reach UniFi');
    await expect(page.locator('.tunnel').nth(1)).toContainText('Connected');
  });

  test('disconnecting forgets the key', async ({ page, boot }) => {
    await boot(windows());
    await signIn(page);
    await connect(page);
    await page.getByRole('button', { name: 'Disconnect UniFi' }).click();
    await expect(page.locator('#unifi-find')).toBeVisible();
    const stored = await page.evaluate(() => [...window.__STORAGE__.keys()]);
    expect(stored).not.toContain('unifiKey');
    expect(stored).not.toContain('unifiLink');
  });

  test('is not offered where there is nowhere safe to keep a key', async ({ page, boot }) => {
    await boot({ os: 'Linux' });
    await signIn(page);
    await expect(page.locator('#unifi-btn')).toBeHidden();
  });
});
