# Security policy

## Reporting a vulnerability

Please report privately through
[GitHub Security Advisories](https://github.com/vonRoX/PIA-WireGuard-Generator/security/advisories/new)
rather than opening a public issue.

Useful things to include: what an attacker can do, how to reproduce it, and the version you tested.
A proof of concept helps but is not required.

This is a small project maintained in spare time. Expect an initial response within a week, and
please give a fix a reasonable window before disclosing.

**Never include a real password, session token, or unredacted `.conf` file in a report.** Redact
everything after `PrivateKey =`.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.x     | Yes       |
| 1.x     | No — upgrade; 1.x contains a command-injection vulnerability and disables TLS verification on one request |

## What this app does with your data

- **Password** — sent once, over TLS, to `privateinternetaccess.com` in exchange for a session token.
  It is never placed on a command line and is cleared from the window after sign-in. It is written to
  disk only on Windows, only if you tick "Remember my password", which is off by default, and only as
  DPAPI ciphertext that your Windows account on that computer can open. Signing out deletes it.
- **Session token** — kept in memory. Written to local storage only if you tick "Stay signed in",
  which is off by default, and then with a recorded expiry. Signing out deletes it. That storage is
  a `.storage` folder beside the executable; the app restricts it to your account (`0700`) the first
  time it writes, because the framework's default would leave it readable by every local user.
- **Private key** — generated on your machine and never sent to PIA, which only receives the public
  key. Saved configurations are written with owner-only permissions. If you connect a UniFi console
  and press "Update UniFi", the new private key is sent to that console, over TLS, and nowhere else.
- **UniFi API key** (Windows only, and only if you connect a console) — stored as DPAPI ciphertext
  that your Windows account on that computer can open, together with the fingerprint of the console it
  belongs to. It is sent only to the console whose certificate you confirmed when connecting. An API
  key can change settings on the console. "Disconnect UniFi" deletes the stored copy; delete the key
  in UniFi to revoke it. Signing out of PIA does not disconnect UniFi.
- **Everything else** — nothing. No analytics, no crash reporting, no update checks. The only hosts
  the app contacts are Private Internet Access's (`privateinternetaccess.com`,
  `serverlist.piaservers.net` and the servers it lists) and the UniFi console you connect, if any. A
  test fails the build if any other URL appears in the source, and the window's
  Content-Security-Policy blocks remote content at runtime.

## Threat model, briefly

The app defends against a network attacker who can intercept its traffic (certificates are verified
against PIA's own CA, or for a UniFi console against the one certificate you confirmed, and failure
aborts the operation), against another local user reading
credentials from process arguments or from the saved configuration file, and against hostile input
in your own password reaching a shell.

Connecting a UniFi console trusts whoever answers that first time, as SSH does, so do it on your own
network. The fingerprint is shown for anyone who wants to compare it.

It does not defend against malware already running as your user, a compromised PIA account, or a
compromised Private Internet Access. It also cannot protect a `.conf` file after you have copied it
somewhere else — treat that file as the credential it is.
