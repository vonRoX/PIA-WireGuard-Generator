/**
 * The saved password: what goes to PowerShell, what comes back, and — on
 * Windows — that DPAPI really does encrypt and return it.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { LoginVault, PROTECT_COMMAND, UNPROTECT_COMMAND } from '../resources/js/core/login-vault.js';
import { ErrorCode } from '../resources/js/core/errors.js';
import { shellExec } from './helpers.js';

const LOGIN = { username: 'p1234567', password: 'pä$$"w`o\'rd %PATH% & $(whoami) — 密码' };

/** Reversible and obviously not encryption: stands in for DPAPI's round trip. */
const reverse = (text) => Buffer.from(Buffer.from(text, 'base64').reverse()).toString('base64');

function fakePowerShell(overrides = {}) {
  const calls = [];
  const exec = async (command, options) => {
    calls.push({ command, stdIn: options.stdIn });
    return { exitCode: 0, stdOut: reverse(options.stdIn), stdErr: '', ...overrides };
  };
  return { exec, calls };
}

describe('LoginVault', () => {
  test('gives back exactly what was sealed', async () => {
    const { exec, calls } = fakePowerShell();
    const vault = new LoginVault(exec);

    assert.deepEqual(await vault.open(await vault.seal(LOGIN)), LOGIN);
    assert.deepEqual(calls.map((call) => call.command), [PROTECT_COMMAND, UNPROTECT_COMMAND]);
  });

  test('sends the password on stdin only, as plain base64', async () => {
    const { exec, calls } = fakePowerShell();
    await new LoginVault(exec).seal(LOGIN);

    assert.match(calls[0].stdIn, /^[A-Za-z0-9+/]+=*$/, 'anything else would meet the console code page');
    assert.equal(calls[0].command, PROTECT_COMMAND);
  });

  test('refuses to store anything when encrypting failed', async () => {
    const failures = [
      { exitCode: 1, stdOut: '' },
      { exitCode: 0, stdOut: '' },
      { exitCode: 1, stdOut: 'AAAA' },
      { exitCode: 0, stdOut: 'Cannot invoke method.' },
    ];
    for (const failure of failures) {
      await assert.rejects(new LoginVault(fakePowerShell(failure).exec).seal(LOGIN),
        { code: ErrorCode.STORAGE }, JSON.stringify(failure));
    }
  });

  test('refuses an answer that is just the request back, which would be the password in base64', async () => {
    const echo = async (_command, options) => ({ exitCode: 0, stdOut: options.stdIn, stdErr: '' });
    await assert.rejects(new LoginVault(echo).seal(LOGIN), { code: ErrorCode.STORAGE });
  });

  test('a login that cannot be opened is an error, and its details quote nothing', async () => {
    const { exec } = fakePowerShell({ exitCode: 1, stdOut: '', stdErr: 'something with a secret in it' });

    await assert.rejects(new LoginVault(exec).open('AAAA'), (err) => {
      assert.equal(err.code, ErrorCode.STORAGE);
      assert.equal(err.detail, 'powershell.exe exit code 1');
      return true;
    });
  });

  test('a decrypted value that is not a complete login is refused', async () => {
    for (const value of ['not json', '{}', '{"username":"p1"}', '{"username":"p1","password":""}', 'null']) {
      const exec = async () => ({ exitCode: 0, stdOut: Buffer.from(value).toString('base64'), stdErr: '' });
      await assert.rejects(new LoginVault(exec).open('AAAA'), { code: ErrorCode.STORAGE }, value);
    }
  });
});

describe('LoginVault on real Windows', { skip: process.platform !== 'win32' && 'needs DPAPI' }, () => {
  test('DPAPI encrypts through cmd.exe and returns every character', async () => {
    const vault = new LoginVault(shellExec);
    const sealed = await vault.seal(LOGIN);

    const bytes = Buffer.from(sealed, 'base64');
    assert.ok(!bytes.includes(LOGIN.username) && !bytes.includes(Buffer.from(LOGIN.password)), 'stored in the clear');
    // Every DPAPI blob opens with version 1 and the provider's GUID.
    assert.equal(bytes.subarray(0, 8).toString('hex'), '01000000d08c9ddf');

    assert.deepEqual(await vault.open(sealed), LOGIN);
  });

  test('ciphertext that was altered does not open', async () => {
    const vault = new LoginVault(shellExec);
    const bytes = Buffer.from(await vault.seal(LOGIN), 'base64');
    bytes[bytes.length - 1] ^= 0xff;

    await assert.rejects(vault.open(bytes.toString('base64')), { code: ErrorCode.STORAGE });
  });
});
