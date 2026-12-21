/**
 * The saved PIA sign-in, encrypted by Windows.
 *
 * PIA ends every session after a day, so staying signed in for longer means
 * signing in again, and that takes the password. It is kept only when the user
 * ticks "Remember my password", and only as DPAPI ciphertext: this Windows
 * account on this computer can open it, and a copied file, a backup or another
 * account cannot. A program already running as the user can — the same limit
 * `scripts/pia-unifi-sync.ps1` documents for the credentials it stores.
 *
 * DPAPI is reached through Windows PowerShell, by the rules curl is held to:
 * both commands are constants, and the login travels on stdin. It goes as
 * base64, which keeps it clear of the console code page that would otherwise
 * mangle a non-ASCII password.
 *
 * Only Windows gets this. Elsewhere there is no vault, and the app does not
 * offer the option rather than offering a weaker one under the same name.
 */

import { AppError, ErrorCode } from './errors.js';

// The full path matters: cmd.exe looks in the current directory before PATH, and
// this app is typically started from Downloads. The assembly is loaded through
// reflection because Add-Type lives in a module, which Windows PowerShell cannot
// load when the app was started from a PowerShell 7 terminal.
export const PROTECT_COMMAND = `%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference = 'Stop'; [void][Reflection.Assembly]::LoadWithPartialName('System.Security'); [Console]::Out.Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()), $null, 'CurrentUser')))"`;

export const UNPROTECT_COMMAND = `%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference = 'Stop'; [void][Reflection.Assembly]::LoadWithPartialName('System.Security'); [Console]::Out.Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()), $null, 'CurrentUser')))"`;

/** @typedef {{username: string, password: string}} SavedLogin */

export class LoginVault {
  /** @param {import('./http.js').ExecFn} exec */
  constructor(exec) {
    this.exec = exec;
  }

  /**
   * @param {SavedLogin} login
   * @returns {Promise<string>} ciphertext, safe to write to disk
   */
  async seal({ username, password }) {
    const plain = encodeText(JSON.stringify({ username, password }));
    const result = await this.run(() => this.exec(PROTECT_COMMAND, { stdIn: plain }));

    // An answer that merely echoes the request would be the password in base64.
    if (!result.output || result.output === plain) {
      throw new AppError(ErrorCode.STORAGE,
        'Windows could not encrypt your password, so it was not saved.', { detail: result.detail });
    }
    return result.output;
  }

  /**
   * @param {string} sealed
   * @returns {Promise<SavedLogin>}
   */
  async open(sealed) {
    const result = await this.run(() => this.exec(UNPROTECT_COMMAND, { stdIn: sealed }));

    const login = decodeLogin(result.output);
    if (!login) {
      throw new AppError(ErrorCode.STORAGE,
        'Your saved password could not be opened. It only works for the Windows account and computer that ' +
        'saved it. Sign in once to save it again.', { detail: result.detail });
    }
    return login;
  }

  /**
   * PowerShell's stderr is dropped rather than quoted in `detail`: it is the one
   * stream here whose contents this app does not control.
   *
   * @param {() => Promise<import('./http.js').ExecResult>} invoke
   * @returns {Promise<{output: string, detail: string}>}
   */
  async run(invoke) {
    let result;
    try {
      result = await invoke();
    } catch {
      return { output: '', detail: 'powershell.exe could not be started' };
    }

    const output = (result.stdOut || '').trim();
    const usable = result.exitCode === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(output);
    return { output: usable ? output : '', detail: `powershell.exe exit code ${result.exitCode}` };
  }
}

/** @param {string} text */
function encodeText(text) {
  return btoa(Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join(''));
}

/**
 * @param {string} encoded
 * @returns {SavedLogin|null}
 */
function decodeLogin(encoded) {
  if (!encoded) return null;
  try {
    const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    const login = JSON.parse(new TextDecoder().decode(bytes));
    const complete = Boolean(login) && typeof login.username === 'string' && login.username !== '' &&
      typeof login.password === 'string' && login.password !== '';
    return complete ? { username: login.username, password: login.password } : null;
  } catch {
    return null;
  }
}
