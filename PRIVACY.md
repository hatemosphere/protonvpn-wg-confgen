# Privacy policy

protonvpn-wg-confgen is a command-line tool that runs on your machine. It has no
servers of its own, no telemetry, analytics, crash reporting or update checks.
The author receives no data from it.

This policy covers the tool as published in this repository and in its release
packages (GitHub releases, Homebrew, winget).

## What leaves your machine

The tool talks to one service: the Proton VPN API (`https://vpn-api.proton.me`,
or the URL given with `--api-url`), over HTTPS. What it sends is what Proton's
official Linux client sends for the same actions:

- **Login**: your username and a SRP proof computed locally from your password.
  The password itself is never sent.
- **Second factor**: the 2FA code you type, or the signed answer from your
  security key. A security key PIN goes only to the key over USB, never to Proton.
- **CAPTCHA (error 9001)**: the tool prints a link to `https://verify.proton.me`.
  You open it in a browser of your choice; the tool sends only the challenge
  token back to Proton on retry.
- **Certificates**: the WireGuard public key, the requested duration and
  features (NetShield, Moderate NAT, port forwarding, VPN accelerator). For a
  persistent configuration (the default) also a device name, which appears in
  your Proton dashboard. If you do not set `--device-name`, it is
  `WireGuard-<username>-<unix time>`. `--no-save` sends no device name.
- **Account and server lookups**: requests for the server list, server status,
  location, VPN plan, client configuration, feature flags and notifications,
  plus certificate listing and revocation when you ask for them.
- Every request carries the headers of Proton's official Linux client
  (`x-pm-appversion`, `User-Agent`).

How Proton handles this data is governed by Proton's own privacy policy:
https://proton.me/legal/privacy

If `HTTPS_PROXY` or `HTTP_PROXY` is set, requests go through that proxy. HTTPS
requests are tunnelled with CONNECT, so the proxy sees the API host name but not
the content. Proxy credentials in those variables are sent only to the proxy.

The WireGuard private key never leaves your machine.

## What is stored on your machine

- **Session file**: `~/.protonvpn-session.json`, holding the Proton session
  (UID, access and refresh tokens, scopes), your username, when it was saved,
  when it expires and your plan tier. Written with `0600` permissions.
  - Lifetime: until the API's expiry (30 days at the time of writing), or
    shorter with `--session-duration`. It is refreshed when fewer than 7 days
    remain, and deleted when found expired.
  - `--no-session`: nothing is read or written.
  - `--clear-session`: deletes the file before logging in again.
- **WireGuard configuration**: the `.conf` file at `--output` (default
  `protonvpn.conf` in the current directory), holding the private key, the
  server and the certificate details. Written with `0600` permissions.

Nothing else is written: no logs, caches or history. Passwords, 2FA codes,
security key PINs and CAPTCHA tokens are held in memory for the run only.
Output, including `--debug`, goes to your terminal and is not stored.

## Removing data

- Local: delete `~/.protonvpn-session.json` (or run with `--clear-session`)
  and the `.conf` files you generated.
- Proton side: `--revoke-serial <serial>` revokes a certificate;
  `--list-configs` lists them. Configurations can also be deleted in the
  Proton VPN dashboard. Deleting the session file does not sign the session
  out at Proton; it expires on its own, or can be ended from the sessions list
  in your Proton account security settings.

## Contact

Questions or concerns: https://github.com/hatemosphere/protonvpn-wg-confgen/issues

Changes to this policy are tracked in this file's git history.
