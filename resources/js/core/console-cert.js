/**
 * Reading a UniFi console's certificate, before anyone has decided to trust it.
 *
 * A console ships with a certificate it signed itself, so there is no authority
 * to ask whether it is genuine. The app does what SSH does: show the user who
 * answered, once, and from then on talk to exactly that certificate or not at
 * all. This is the "show" half.
 *
 * curl cannot hand over a certificate it refuses to trust, so the read goes
 * through Windows PowerShell. Verification is not switched off for it: the
 * callback notes the certificate and then *rejects* it, every time, so the
 * handshake never completes and there is no connection anything could be sent
 * over. The command is a constant, and the address travels on stdin, by the
 * rules every other command in this app is held to.
 */

import { AppError, ErrorCode } from './errors.js';

// Written without a pipe, a comparison sign or a cmdlet: the first two mean
// something to cmd.exe, and cmdlets live in modules that Windows PowerShell
// cannot load when the app was started from a PowerShell 7 terminal.
export const READ_CERTIFICATE_COMMAND = `%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference = 'Stop'; $to = [Console]::In.ReadToEnd().Trim().Split(' '); $tcp = [Net.Sockets.TcpClient]::new(); if (-not $tcp.ConnectAsync($to[0], [int]$to[1]).Wait(8000)) { exit 3 }; $seen = [Collections.ArrayList]::new(); $reject = [Net.Security.RemoteCertificateValidationCallback]{ param($sender, $certificate) [void]$seen.Add($certificate.GetRawCertData()); $false }; $tls = [Net.Security.SslStream]::new($tcp.GetStream(), $false, $reject); try { $tls.AuthenticateAsClient($to[0], $null, 'Tls12', $false) } catch { }; $tcp.Close(); if ($seen.Count -eq 0) { exit 4 }; $found = [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$seen[0]); [Console]::Out.Write([Convert]::ToBase64String($found.RawData) + ' ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($found.GetNameInfo('DnsName', $false))))"`;

/** PowerShell's exit code when it connected but was shown no certificate. */
const NO_CERTIFICATE = 4;

const HOST_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;

/**
 * @typedef {object} ConsoleCertificate
 * @property {string} pem
 * @property {string} name        the name it carries, e.g. `unifi.local`; requests are verified against it
 * @property {string} fingerprint SHA-256, colon-separated upper-case hex
 */

export class CertificateReader {
  /** @param {import('./http.js').ExecFn} exec */
  constructor(exec) {
    this.exec = exec;
  }

  /**
   * @param {{host: string, port: number}} address from `parseConsoleAddress`
   * @returns {Promise<ConsoleCertificate>}
   */
  async read({ host, port }) {
    const unreachable = (detail) => new AppError(ErrorCode.NETWORK,
      'No UniFi console answered at that address. Check the address, and that this computer is on the same network.',
      { detail });

    let result;
    try {
      result = await this.exec(READ_CERTIFICATE_COMMAND, { stdIn: `${host.replace(/^\[|\]$/g, '')} ${port}` });
    } catch {
      throw unreachable('powershell.exe could not be started');
    }

    if (result.exitCode === NO_CERTIFICATE) {
      throw new AppError(ErrorCode.TLS,
        'Something answered at that address, but not over a secure connection a UniFi console would use.',
        { detail: `powershell.exe exit code ${result.exitCode}` });
    }

    // `MII` is how any certificate begins once it is base64. The name may be
    // missing, and its separator goes with it when the output is trimmed.
    const answer = /^(MII[A-Za-z0-9+/]+={0,2}) ?([A-Za-z0-9+/]*={0,2})$/.exec((result.stdOut || '').trim());
    if (result.exitCode !== 0 || !answer) throw unreachable(`powershell.exe exit code ${result.exitCode}`);

    const name = new TextDecoder().decode(decode(answer[2]));
    if (!HOST_NAME.test(name)) {
      throw new AppError(ErrorCode.TLS,
        'That console uses a certificate this app cannot check yet. Only the certificate a console comes with is supported.',
        { detail: `certificate name: ${name.slice(0, 80) || '(none)'}` });
    }

    return { pem: toPem(answer[1]), name, fingerprint: await fingerprintOf(decode(answer[1])) };
  }
}

/** @param {string} base64 */
function decode(base64) {
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
}

/** @param {string} base64 */
function toPem(base64) {
  return `-----BEGIN CERTIFICATE-----\n${base64.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}

/** @param {Uint8Array} der */
async function fingerprintOf(der) {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', der));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0').toUpperCase()).join(':');
}
