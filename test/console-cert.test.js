/**
 * Reading a UniFi console's certificate before it is trusted.
 *
 * The Windows half runs the real command through cmd.exe against a real TLS
 * server, because that is the only way to know that it quotes, that it reports
 * the certificate the server holds, and that it leaves without completing the
 * handshake.
 */

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';

import { CertificateReader, READ_CERTIFICATE_COMMAND } from '../resources/js/core/console-cert.js';
import { AppError, ErrorCode } from '../resources/js/core/errors.js';
import { CONSOLE_ALT_NAMES, hasOpenssl, mintSelfSignedLeaf, recordingExec, shellExec, startEchoServer, startTlsServer } from './helpers.js';

const skip = hasOpenssl() ? false : 'openssl is not on PATH, so no test certificate can be minted';
const base64 = (value) => Buffer.from(value).toString('base64');
const answering = (stdOut, exitCode = 0) => recordingExec({ exitCode, stdOut, stdErr: 'C:\\Users\\someone' });

describe('reading a console certificate', { skip }, () => {
  let leaf;
  let der;
  before(() => {
    leaf = mintSelfSignedLeaf('unifi.local', CONSOLE_ALT_NAMES);
    der = new X509Certificate(leaf.cert).raw;
  });
  after(() => leaf.cleanUp());

  test('reports the certificate, its name and its fingerprint', async () => {
    const exec = answering(base64(der));
    const found = await new CertificateReader(exec).read({ host: '192.168.1.1', port: 443 });

    const parsed = new X509Certificate(found.pem);
    assert.deepEqual(parsed.raw, der, 'the PEM must be the certificate that was presented');
    assert.equal(found.fingerprint, parsed.fingerprint256);
    assert.equal(found.name, 'unifi.local');
    assert.deepEqual(exec.calls, [{ command: READ_CERTIFICATE_COMMAND, stdIn: '192.168.1.1 443' }]);
  });

  test('an IPv6 address loses the brackets only a URL needs', async () => {
    const exec = answering(base64(der));
    await new CertificateReader(exec).read({ host: '[fd00::1]', port: 8443 });
    assert.equal(exec.calls[0].stdIn, 'fd00::1 8443');
  });

  test('picks a name curl can be pointed at, wherever it is in the list', async () => {
    const cases = [
      ['DNS:[::1],IP:127.0.0.1,DNS:localhost,DNS:unifi.local', 'unifi.local'],
      ['DNS:*.example.com,DNS:unifi.example.com', 'unifi.example.com'],
      ['DNS:[::1],DNS:localhost', 'localhost'],
    ];
    for (const [altNames, expected] of cases) {
      const other = mintSelfSignedLeaf('not-this-one', altNames);
      const exec = answering(base64(new X509Certificate(other.cert).raw));
      other.cleanUp();
      assert.equal((await new CertificateReader(exec).read({ host: '192.168.1.1', port: 443 })).name, expected);
    }
  });

  test('says which kind of nothing it found, and never quotes PowerShell', async () => {
    const withNames = (altNames) => {
      const other = mintSelfSignedLeaf('unifi.local', altNames);
      other.cleanUp();
      return base64(new X509Certificate(other.cert).raw);
    };
    const cases = [
      [answering('', 1), ErrorCode.NETWORK, /No UniFi console answered/],
      [answering('', 3), ErrorCode.NETWORK, /No UniFi console answered/],
      [answering('', 4), ErrorCode.TLS, /not over a secure connection/],
      [answering('something else'), ErrorCode.NETWORK, /No UniFi console answered/],
      [answering(withNames('DNS:*.example.com,DNS:[::1]')), ErrorCode.TLS, /cannot check yet/],
      [answering(withNames('IP:192.168.1.1')), ErrorCode.TLS, /cannot check yet/],
      [answering(base64(der.subarray(0, 200))), ErrorCode.TLS, /cannot check yet/],
      [async () => { throw new Error('spawn failed'); }, ErrorCode.NETWORK, /No UniFi console answered/],
    ];
    for (const [exec, code, message] of cases) {
      await assert.rejects(new CertificateReader(exec).read({ host: '192.168.1.1', port: 443 }), (err) => {
        assert.ok(err instanceof AppError);
        assert.equal(err.code, code);
        assert.match(err.message, message);
        assert.doesNotMatch(err.message + err.detail, /someone/);
        return true;
      });
    }
  });
});

describe('reading a certificate with real Windows PowerShell', {
  skip: skip || (process.platform !== 'win32' && 'needs Windows PowerShell'),
}, () => {
  let leaf;
  let server;
  before(async () => {
    leaf = mintSelfSignedLeaf('unifi.local', CONSOLE_ALT_NAMES);
    server = await startTlsServer(leaf, () => ({ status: 200, body: '{}' }));
  });
  after(async () => {
    await server.close();
    leaf.cleanUp();
  });

  test('returns exactly the certificate the server holds, and sends it nothing', async () => {
    const found = await new CertificateReader(shellExec).read({ host: '127.0.0.1', port: server.port });

    const real = new X509Certificate(leaf.cert);
    assert.deepEqual(new X509Certificate(found.pem).raw, real.raw);
    assert.equal(found.fingerprint, real.fingerprint256);
    assert.equal(found.name, 'unifi.local');
    assert.equal(server.requests.length, 0, 'looking must not amount to connecting');
  });

  test('a port nobody listens on is reported as nobody answering', async () => {
    const gone = await startEchoServer();
    await gone.close();
    await assert.rejects(new CertificateReader(shellExec).read({ host: '127.0.0.1', port: gone.port }),
      (err) => err.code === ErrorCode.NETWORK);
  });
});
