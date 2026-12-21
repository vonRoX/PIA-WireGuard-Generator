/**
 * "Refresh UniFi Tunnels.cmd", the double-click form of the UniFi refresh.
 *
 * The Windows half runs the real batch file and the real PowerShell launcher
 * behind it, against a stand-in for the sync script that reports how it was
 * called. Nothing reaches a console or PIA.
 */

import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createSecretStore, withoutPowerShell7ModulePath } from '../scripts/engine/secrets.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NAME = 'Refresh UniFi Tunnels.cmd';

describe('the double-click launcher', () => {
  const code = readFileSync(join(ROOT, NAME), 'utf8')
    .split(/\r?\n/).filter((line) => !/^\s*rem\b/i.test(line)).join('\n');

  test('writes to the console: a dry run would look like it had worked', () => {
    assert.match(code, /-File "%SYNC%" --apply$/m);
  });

  test('finds everything from its own folder, and PowerShell from Windows', () => {
    assert.match(code, /set "SYNC=%~dp0scripts\\pia-unifi-sync\.ps1"/);
    assert.match(code, /set "PS=%SystemRoot%\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe"/);
    assert.doesNotMatch(code, /^\s*powershell/im, 'a bare name would run one lying in the folder');
  });

  test('asks for credentials only when none are stored, and stops if that fails', () => {
    assert.match(code, /if not exist "%LOCALAPPDATA%\\pia-unifi-sync\\credentials\.xml" \(\n[^\n]*-SetCredentials\n\)\nif errorlevel 1 set "RESULT=1"/);
    assert.match(code, /if "%RESULT%"=="0" [^\n]*--apply/);
  });

  test('keeps the window open so the outcome can be read', () => {
    assert.match(code, /^pause$/m);
  });
});

describe('the double-click launcher on real Windows', { skip: process.platform !== 'win32' && 'needs cmd.exe' }, () => {
  // %TEMP% can be the short 8.3 form (C:\Users\RUNNER~1); PowerShell reports the long one.
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'pia-refresh-')));
  after(() => rmSync(base, { recursive: true, force: true }));

  // A folder name with everything cmd.exe likes to trip over.
  const folder = join(base, 'My tunnels & (PIA)');
  const local = join(base, 'local');
  const report = join(base, 'report.json');

  mkdirSync(join(folder, 'scripts'), { recursive: true });
  copyFileSync(join(ROOT, 'scripts', 'pia-unifi-sync.ps1'), join(folder, 'scripts', 'pia-unifi-sync.ps1'));
  writeFileSync(join(folder, 'pia-unifi-sync.json'), '{}');
  writeFileSync(join(folder, NAME), readFileSync(join(ROOT, NAME), 'utf8').replace(/\r?\n/g, '\r\n'));
  writeFileSync(join(folder, 'scripts', 'pia-unifi-sync.mjs'), `
    import { writeFileSync } from 'node:fs';
    writeFileSync(process.env.REPORT, JSON.stringify({
      argv: process.argv.slice(2), user: process.env.PIA_USERNAME, password: process.env.PIA_PASSWORD,
    }));
    process.exit(Number(process.env.SYNC_EXIT));
  `);

  const run = (exit) => spawnSync('cmd.exe', ['/d', '/s', '/c', `""${join(folder, NAME)}""`], {
    // Explorer does not hand a double-clicked file PowerShell 7's module path; CI's shell does.
    env: { ...withoutPowerShell7ModulePath(process.env), LOCALAPPDATA: local, REPORT: report, SYNC_EXIT: String(exit) },
    windowsVerbatimArguments: true,
    input: '\r\n',
    encoding: 'utf8',
    timeout: 90_000,
  });

  test('refreshes for real with the stored credentials, and reports how it went', async () => {
    await createSecretStore({ storeDir: join(local, 'pia-unifi-sync') })
      .write({ piaUsername: 'p1234567', piaPassword: 'p&ss "w%rd!', unifiApiKey: 'test-key' });

    const good = run(0);
    assert.equal(good.status, 0, good.stdout + good.stderr);

    const { argv, user, password } = JSON.parse(readFileSync(report, 'utf8'));
    assert.deepEqual(argv, ['--config', join(folder, 'pia-unifi-sync.json')], 'no --dry-run: this one writes');
    assert.equal(user, 'p1234567');
    assert.equal(password, 'p&ss "w%rd!');
    assert.ok(!good.stdout.includes('w%rd'), 'the password was printed');

    assert.equal(run(1).status, 1, 'a failed refresh must not look like a success');
  });
});
