# protonvpn-wg-confgen

[![CI](https://github.com/hatemosphere/protonvpn-wg-confgen/actions/workflows/ci.yml/badge.svg)](https://github.com/hatemosphere/protonvpn-wg-confgen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hatemosphere/protonvpn-wg-confgen?include_prereleases)](https://github.com/hatemosphere/protonvpn-wg-confgen/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

Generate WireGuard configuration files for ProtonVPN from the command line, picking the best server in the countries you ask for. Headless-friendly: log in once, then rotate configs unattended.

## Quickstart

Runs on macOS, Linux and Windows (amd64 and arm64, plus armv7 on Linux).

```bash
# macOS or Linux, with Homebrew
brew install hatemosphere/tap/protonvpn-wg-confgen

# Log in (prompts for the password and 2FA code) and write the best server in Switzerland or Germany
protonvpn-wg-confgen --username <user> --countries CH,DE --output protonvpn.conf

# Bring the tunnel up (WireGuard tools); on Windows, import the file into the WireGuard app
sudo wg-quick up ./protonvpn.conf
```

On Windows, or without Homebrew, grab a binary from the [latest release](https://github.com/hatemosphere/protonvpn-wg-confgen/releases/latest), see [Installation](#installation). Update with `brew upgrade protonvpn-wg-confgen`.

## Motivation

I wanted to automatically rotate VPN servers on my private HTPC Linux host running WireGuard, and since I'm already paying for a Proton bundle subscription, why not just use theirs? Unfortunately, as of the time of writing, they didn't have a good programmatic headless way to generate WireGuard profiles, so I did my research and reverse-engineered their APIs (which was a pain in the butt) and created this. The idea is to run this code as a daemon and restart the WireGuard client on profile file change.

## Features

- Username/password login with SRP, including 2FA with an authenticator app or a FIDO2 security key; password from a prompt, a flag, or stdin for password managers
- Session persistence and automatic refresh, so headless runs only need the password once
- Picks the best server the way the official clients do: lowest `Score`, computed for your location when Proton serves the v2 server list
- Filters by country, tier, P2P, and Secure Core, or targets one server by name
- Persistent configurations (visible in the ProtonVPN dashboard) or session-only ones that are never registered on the account
- VPN accelerator, NAT-PMP port forwarding, Moderate NAT, NetShield, and IPv6
- Lists servers and registered configurations, as a table or as JSON for scripting
- Renews certificates without generating a new key pair, and revokes them

## Installation

With [Homebrew](https://brew.sh) on macOS or Linux:

```bash
brew install hatemosphere/tap/protonvpn-wg-confgen
```

The binaries are not notarized by Apple, so the cask clears the macOS quarantine flag on install.

Or download a binary for your platform from the [latest release](https://github.com/hatemosphere/protonvpn-wg-confgen/releases/latest). Archives are named `protonvpn-wg-confgen_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) and are published with a `checksums.txt` (SHA-256):

```bash
tar xzf protonvpn-wg-confgen_*_linux_amd64.tar.gz
./protonvpn-wg-confgen --help
```

Each archive also has a build provenance attestation tying it to the tagged source and the release workflow. Check it with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify protonvpn-wg-confgen_*_linux_amd64.tar.gz -R hatemosphere/protonvpn-wg-confgen
```

Or build from source (requires Go 1.27+):

```bash
git clone https://github.com/hatemosphere/protonvpn-wg-confgen
cd protonvpn-wg-confgen
make build          # produces ./build/protonvpn-wg-confgen
```

`make build` stamps the binary with the version the official ProtonVPN Linux client currently identifies as, fetched from upstream at build time. A plain `go build` falls back to the version compiled into `internal/constants`. Proton rejects or blocks logins from clients it does not recognize, so prefer `make build`.

You will need a ProtonVPN account; a free one works, with the tier caveats noted below.

## Usage

```bash
protonvpn-wg-confgen --username <user> --countries <codes> [flags]
protonvpn-wg-confgen --username <user> --server <name> [flags]
protonvpn-wg-confgen --username <user> --list-servers [--countries <codes>]
protonvpn-wg-confgen --username <user> --list-configs
protonvpn-wg-confgen --username <user> --renew-serial <serial>
protonvpn-wg-confgen --username <user> --revoke-serial <serial>
```

`username` is optional and prompted for when omitted, as is the password. Either `countries` or `server` is required when generating a configuration.

### Passing flags

Flags are given as `--name value` or `--name=value`; the two forms are interchangeable. Booleans are switches: `--ipv6` turns one on, and the ones that default to on are turned off with `=false`, e.g. `--accelerator=false`. A single dash (`-name`) is accepted too, so older invocations keep working. `--help` prints every flag grouped as below.

### Modes

| Flag | Description |
|------|-------------|
| *(default)* | Generate a WireGuard configuration |
| `list-servers` | List available servers (country, name, city, load, score, tier, features) and exit. Honors `--countries`, `--secure-core`, `--p2p-only`, and `--free-only` |
| `list-configs` | List persistent configurations on the account (SerialNumber, mode, DeviceName, expiry, key fingerprint) and exit |
| `with-sessions` | With `list-configs`: also list session certificates, yours from `--no-save` and those of Proton's own apps on your devices |
| `json` | With `list-servers` or `list-configs`: print JSON on stdout for scripting. See [JSON output](#json-output) |
| `renew-serial <serial>` | Renew a persistent certificate by SerialNumber, reusing its existing key and its current features. Writes no `.conf` file. Pass a feature flag explicitly to change it on renewal. The API issues a replacement certificate with a **new serial** and retires the old one, so scripts must read the new serial from the output |
| `revoke-serial <serial>` | Revoke a certificate by SerialNumber, persistent or session. Fails if no certificate has that serial |

### Server selection

| Flag | Default | Description |
|------|---------|-------------|
| `countries` | | Comma-separated country codes, e.g. `US,NL,CH`. Always matches the **exit** country |
| `server` | | Target one server by name, e.g. `UA#122`. Alternative to `--countries`, and bypasses the filters below |
| `p2p-only` | `true` | Use only P2P-enabled servers |
| `secure-core` | `false` | Use only Secure Core servers |
| `free-only` | `false` | Use only Free tier servers |
| `prefer-in-country` | `false` | Pick servers hosted in their exit country over Smart Routing ones (hosted elsewhere, e.g. BR servers in Miami), falling back to Smart Routing when none are online. The official clients rank by score alone |
| `debug` | `false` | Print every server that survived filtering |

### Output and network

| Flag | Default | Description |
|------|---------|-------------|
| `output` | `protonvpn.conf` | Output file path |
| `device-name` | *(generated)* | Device name shown in the ProtonVPN dashboard |
| `ipv6` | `false` | Enable IPv6 |
| `dns` | *(per `--ipv6`)* | Comma-separated DNS servers |
| `allowed-ips` | *(per `--ipv6`)* | Comma-separated allowed IPs |
| `accelerator` | `true` | VPN accelerator |
| `port-forwarding` | `false` | NAT-PMP port forwarding (Plus tier, P2P servers) |
| `netshield` | `0` | `0`: off, `1`: block malware, `2`: block malware, ads and trackers |
| `moderate-nat` | `false` | Moderate NAT (paid plans). Cannot be combined with `--port-forwarding` |

### Certificate and session

| Flag | Default | Description |
|------|---------|-------------|
| `duration` | `365d` (`7d` with `--no-save`) | Certificate lifetime, e.g. `30m`, `24h`, `7d`, `1h30m`. Min `10m`, max `365d` (`7d` with `--no-save`) |
| `no-save` | `false` | Issue a session-only certificate, never registered on the account |
| `session-duration` | `0` | Session cache lifetime, e.g. `12h`, `7d`. `0` uses the API expiration. Max `30d` |
| `clear-session` | `false` | Clear the saved session and re-authenticate |
| `no-session` | `false` | Disable session persistence entirely |
| `force-refresh` | `false` | Refresh the session even if it is not expiring soon |
| `hv-token` | | Human verification token to send after completing it on Proton's page, see below. Falls back to `PROTONVPN_HV_TOKEN` |
| `hv-type` | `captcha` | How the `hv-token` verification was completed, as the 9001 error prints it |
| `api-url` | `https://vpn-api.proton.me` | ProtonVPN API base URL |

## Examples

```bash
# Best P2P server across the US and Netherlands
protonvpn-wg-confgen --username myusername --countries US,NL

# Custom DNS and output path
protonvpn-wg-confgen --username myusername --countries CH,DE --dns 1.1.1.1,8.8.8.8 --output switzerland.conf

# A specific server, IPv6 enabled
protonvpn-wg-confgen --username myusername --server UA#122 --ipv6

# Secure Core, 30-day certificate
protonvpn-wg-confgen --username myusername --countries NL,US --secure-core --duration 30d

# Session-only config that never lands in the dashboard
protonvpn-wg-confgen --username myusername --countries US --no-save

# Port forwarding for P2P, or Moderate NAT for gaming (mutually exclusive)
protonvpn-wg-confgen --username myusername --countries NL --port-forwarding
protonvpn-wg-confgen --username myusername --countries NL --moderate-nat

# Free tier only, no session saved to disk
protonvpn-wg-confgen --username myusername --countries US,NL --free-only --no-session
```

Listing and maintenance:

```bash
protonvpn-wg-confgen --username myusername --list-servers --countries US,PL
protonvpn-wg-confgen --username myusername --list-servers --secure-core
protonvpn-wg-confgen --username myusername --list-configs
protonvpn-wg-confgen --username myusername --list-configs --with-sessions
protonvpn-wg-confgen --username myusername --renew-serial "SERIAL12345"
protonvpn-wg-confgen --username myusername --revoke-serial "SERIAL12345"
```

## JSON output

`--json` turns either listing mode into a JSON array on stdout. Status lines and prompts go to stderr, so the output pipes cleanly into [`jq`](https://jqlang.org). Sorting, filtering and picking columns are all done there instead of through more flags.

A server looks like this:

```json
{
  "name": "IS-NL#1",
  "hostname": "is-nl-01.protonvpn.net",
  "country": "NL",
  "entry_country": "IS",
  "city": "Amsterdam",
  "tier": "Plus",
  "load": 27,
  "score": 1.52,
  "features": ["SecureCore"],
  "endpoints": [
    {"hostname": "node-nl-01.protonvpn.net", "entry_ip": "185.159.158.55", "exit_ip": "185.159.158.55", "public_key": "...", "online": true}
  ]
}
```

`country` is the exit country. `host_country` appears only when the server is physically elsewhere. `hostname` is missing when Proton serves the v2 server list, which has none at that level. The same filters apply as for the table, so P2P-only is the default: add `--p2p-only=false` for every server.

The examples assume the list is saved once, which also avoids hitting the API per query:

```bash
protonvpn-wg-confgen --username myusername --list-servers --json > servers.json
```

```bash
# Five least loaded servers in the Netherlands, with hostnames
jq -r 'map(select(.country=="NL")) | sort_by(.load) | .[:5][] | "\(.name)\t\(.load)%\t\(.hostname)"' servers.json

# Sort by any field, or several: city, then load
jq -r 'sort_by(.city, .load) | .[] | [.country, .name, .city, .load] | @tsv' servers.json

# Descending: highest load first
jq -r 'sort_by(-.load) | .[:10][] | "\(.name)\t\(.load)%"' servers.json

# Name and hostname for one country
jq -r '.[] | select(.country=="IS") | "\(.name)\t\(.hostname)"' servers.json

# Servers with a feature: SecureCore, Tor, P2P, Streaming, IPv6
jq -r '.[] | select(.features | index("Streaming")) | .name' servers.json

# Server count per country, largest first
jq -r 'group_by(.country) | map({country: .[0].country, servers: length}) | sort_by(-.servers)[] | "\(.country)\t\(.servers)"' servers.json

# Entry IPs of one server
jq -r '.[] | select(.name=="NL#830") | .endpoints[].entry_ip' servers.json

# CSV export
jq -r '.[] | [.country, .name, .city, .load, .score, .tier, (.features | join("+"))] | @csv' servers.json > servers.csv

# Secure Core routes entering through Iceland
protonvpn-wg-confgen --username myusername --list-servers --secure-core --json \
  | jq -r '.[] | select(.entry_country=="IS") | "\(.name)\t\(.entry_country) -> \(.country)"'
```

Pick a server by your own rule and generate a config for it:

```bash
server=$(jq -r 'map(select(.country=="CH")) | min_by(.load) | .name' servers.json)
protonvpn-wg-confgen --username myusername --server "$server"
```

Registered configurations work the same way. `mode` is `persistent` or `session`, and `expires` is RFC 3339. `features` reports what the certificate records, which depends on the client that created it: a key that is missing was not set and the server default applies, and a certificate created without any features has no `features` at all.

```bash
# Serial, name and expiry
protonvpn-wg-confgen --username myusername --list-configs --json \
  | jq -r '.[] | "\(.serial)\t\(.device_name)\t\(.expires)"'

# Renew everything expiring in the next 30 days (GNU date; on macOS use `date -u -v+30d`)
cutoff=$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)
protonvpn-wg-confgen --username myusername --list-configs --json \
  | jq -r --arg cutoff "$cutoff" '.[] | select(.expires < $cutoff) | .serial' \
  | while read -r serial; do protonvpn-wg-confgen --username myusername --renew-serial "$serial"; done

# Session certificates, with the device that holds each
protonvpn-wg-confgen --username myusername --list-configs --with-sessions --json \
  | jq -r '.[] | select(.mode=="session") | "\(.serial)\t\(.device_name)\t\(.expires)"'

# Revoke every persistent configuration whose name starts with "test-"
protonvpn-wg-confgen --username myusername --list-configs --json \
  | jq -r '.[] | select(.device_name | startswith("test-")) | .serial' \
  | while read -r serial; do protonvpn-wg-confgen --username myusername --revoke-serial "$serial"; done
```

## Persistent vs session-only configurations

Proton issues certificates in one of two modes.

**Persistent** (the default) registers a named configuration on your account. It appears in the ProtonVPN dashboard, is listed by `--list-configs`, can be renewed with `--renew-serial`, and accepts durations up to 365 days.

**Session-only** (`--no-save`) omits `Mode` and `DeviceName` from the request, which is what the official ProtonVPN clients do for an ordinary connection. The `.conf` file is written normally; only the account-side registration is skipped. Consequences:

- Absent from the dashboard and from a plain `--list-configs`. `--list-configs --with-sessions` shows them
- `--renew-serial` does not handle them - generate a new configuration instead
- `--device-name` is ignored
- Capped at 7 days, which is also the default when `--duration` is omitted. Anything between `10m` and `7d` is honored exactly; longer values are rejected up front, because the API would otherwise silently clamp them to 7 days

Either way, the output reports what was actually issued, its serial, and the expiry the API granted:

```
Certificate: session, serial 17323870995, expires 2026-08-05 11:13 UTC
```

### Revoking

`--revoke-serial <serial>` revokes a certificate of either mode. The serial is printed when a configuration is generated or renewed, and listed by `--list-configs` (add `--with-sessions` for session certificates).

```bash
protonvpn-wg-confgen --username myusername --revoke-serial 17323870995
```

This is the same API call the dashboard's delete button makes. The API answers success even when no certificate matches, so the tool checks the count and fails on an unknown or already revoked serial.

Be careful with `--with-sessions`: the list includes the session certificates of Proton's own apps on your devices (they show a device name such as `iPhone18,2`), and can include expired ones. Revoking one of those is revoking that device's credential, so pick serials deliberately instead of revoking every session certificate.

Persistent configurations can also still be deleted from the [ProtonVPN web dashboard](https://account.proton.me/u/0/vpn/WireGuard).

## Server tiers

Free tier servers are excluded unless you ask for them:

| Tier | Selected when | Notes |
|------|---------------|-------|
| Free (0) | `--free-only` | Limited selection, higher load, no P2P |
| Plus (2) | default | Full features, including P2P and Secure Core |
| Visionary (3) | default | Returned by the API for historical and bundle plans |

`--free-only` swaps the tier filter rather than widening it: it selects Free servers *exclusively*. It also disables P2P filtering, since Free servers do not support P2P.

## Secure Core

Secure Core routes traffic through a server in a privacy-friendly country before it exits in your chosen one, which protects against network-based attacks at the exit at the cost of latency.

- Entry countries are always Switzerland (CH), Iceland (IS), or Sweden (SE)
- `--countries` filters the **exit** country - where your traffic appears to come from
- Server names carry both ends, so `IS-NL#1` is Iceland -> Netherlands
- P2P filtering is disabled automatically, since Secure Core servers do not support P2P
- Requires a Plus or higher subscription

## IPv6

Configurations are IPv4-only by default. `--ipv6` additionally assigns the IPv6 interface address `2a07:b944::2:2/128`, adds Proton's internal IPv6 DNS `2a07:b944::2:1`, and routes `::/0`. Explicit `--dns` and `--allowed-ips` override these defaults.

## Authentication

This tool requires an account in [single password mode](https://proton.me/support/single-password), the default for new Proton accounts. Legacy 2-password accounts (separate login and mailbox passwords) must switch first.

**2FA**: authenticator app codes and FIDO2 security keys both work. With both set up, press Enter at the code prompt to use the key; a PIN is asked only if the key or Proton requires one. Keys are reached directly over USB, as the official Linux client does:

- Linux: your user needs access to the key's `hidraw` device, which the udev rules shipped with your distribution's `libfido2` (or `u2f-udev`) package grant.
- macOS: works as is.
- Windows only lets administrators reach a key directly: run from an elevated terminal, or use a code.

Passkeys on a phone and keys over Bluetooth or NFC are not supported.

### Human verification (error 9001)

Proton challenges sign-ins it considers automated, most often from datacenter/VPS
addresses or a machine already connected to a VPN. This is not specific to this
tool - the official clients hit the same challenge and send you to the same page.

On a 9001 the tool prints the link to Proton's verification page. Open it in any
browser, on any device - a phone works - and complete it: a CAPTCHA, or when
Proton offers no CAPTCHA, a code sent to your recovery email or phone. The page
records it with Proton itself, so nothing needs to be copied back:

- In a terminal, the tool waits: press Enter once the page says you are
  verified and the sign-in carries on.
- Without one (cron, `--password-stdin` with no controlling terminal), it
  exits with the link and the command to run once you have completed it:
  `--hv-token <token>` (or `PROTONVPN_HV_TOKEN`), plus `--hv-type` when it
  was not a CAPTCHA.

Proton may also accept the password and then hold the session until you verify,
which it does for accounts without 2FA. The flow is the same; without a
terminal, the rerun releases the saved session instead of signing in again, so
keep session persistence on for it.

Verifications expire and work once. If the retry reports 9001 or 12087, start
over from the new link. Methods that send a code through a separate flow
(`email`, `sms`) cannot be completed this way. Signing in once at
account.proton.me from the same network, or retrying from a residential
connection, may also clear the challenge.

### App version rejected (error 5002 or 5003)

The tool identifies as Proton's official Linux client. When Proton stops
accepting the version it identifies as, every request fails with 5002 or 5003:
update protonvpn-wg-confgen to a release that follows the current client.

### Password from a password manager

`--password-stdin` reads the password from stdin through EOF, so a password manager can pipe it in without the value landing in shell history or `ps`. Requires `--username` and is mutually exclusive with `--password`:

```bash
op read 'op://Personal/Proton/password' | protonvpn-wg-confgen --username myusername --password-stdin --countries NL
```

One trailing LF or CRLF is stripped, spaces are preserved, and empty or multiline input is rejected. With stdin taken by the password, a TOTP code is requested on `/dev/tty` instead; without a controlling terminal, or on Windows, use interactive login.

### Session persistence

Sessions are stored in `~/.protonvpn-session.json` with `0600` permissions, verified before reuse, and tied to the username that created them.

- Proton sessions expire after 30 days (the API's `ExpiresIn`)
- `--session-duration` shortens that; values beyond the API's expiration are capped to it
- Sessions refresh automatically when fewer than 7 days remain
- `--clear-session`, `--force-refresh`, and `--no-session` override the defaults

## Using the generated configuration

On Linux and macOS:

```bash
sudo wg-quick up ./protonvpn.conf
```

On Windows or any GUI client, import the file.

## Security notes

- A fresh WireGuard keypair is generated on every run, except with `--renew-serial`, which reuses the existing key
- Configuration files hold your private key and the session file holds your tokens. Both are written to a temp file in the destination directory, forced to `0600` regardless of umask (repairing an existing permissive file), then renamed into place - atomic on Unix. Symlinks and non-regular files at the destination are refused, so keep the parent directory trusted. Never share the `.conf`
- Any certificate can be revoked with `--revoke-serial`. Session-only ones also expire on their own within 7 days
- What is sent to Proton and stored locally: [PRIVACY.md](PRIVACY.md)

## Project structure

```
.
├── cmd/
│   └── protonvpn-wg/
│       └── main.go         # CLI entry point + command dispatch
├── internal/
│   ├── api/
│   │   ├── types.go        # ProtonVPN API request/response types
│   │   ├── transport.go    # Request building and JSON response handling
│   │   └── wire.go         # Byte-exact HTTP and TLS, matching the official client
│   ├── auth/
│   │   ├── auth.go         # SRP authentication
│   │   ├── errors.go       # API error codes and types
│   │   └── session.go      # Session persistence, refresh, verify
│   ├── config/
│   │   ├── flags.go        # Command-line flag parsing and validation
│   │   └── types.go        # Config struct
│   ├── constants/
│   │   ├── api.go          # API endpoints and version headers
│   │   ├── defaults.go     # Certificate/selection defaults
│   │   ├── session.go      # Session persistence constants
│   │   └── wireguard.go    # WireGuard network defaults
│   ├── timeutil/
│   │   ├── duration.go     # Human-readable duration formatting
│   │   └── parser.go       # Duration parsing
│   ├── validation/
│   │   └── username.go     # Username and country-code validation
│   ├── vpn/
│   │   ├── client.go       # Certificate create + list + server fetch
│   │   └── servers.go      # Server filtering and selection
│   └── wireguard/
│       └── config.go       # .conf file generation
├── test/parity/            # Goldens recorded from the official client, and their recorder
├── Makefile
├── go.mod
├── go.sum
└── README.md
```

See [API_REFERENCE.md](API_REFERENCE.md) for the reverse-engineered API details: endpoints, request formats, response codes, and the measured certificate duration bounds.

## Development

```bash
make build          # build with the current upstream client version
make test           # run tests
make fmt vet lint   # format, vet, lint
make show-version   # print the ProtonVPN client version that would be stamped in
```

### Wire parity with the official client

Proton scores logins by how much a client looks like its own, so requests are built to be indistinguishable from the official Linux client's: same headers in the same order and spelling, same JSON serialization, same TLS ClientHello, one connection per request over HTTP/1.1. `net/http` cannot produce that, so `internal/api/wire.go` writes requests by hand over a [uTLS](https://github.com/refraction-networking/utls) connection.

This is tested against the real thing. `test/parity/official.py` drives Proton's own packages (installed from their apt repository into Ubuntu 26.04) against a recording server and stores the raw bytes in `test/parity/testdata`. `go test ./...` runs the same calls through this client and requires them to match byte for byte, apart from the port, timezone, CPU architecture and the random SRP values. The ClientHello is compared field by field.

```bash
make parity-goldens   # re-record from the official client (needs docker), then run go test
```

Covered: the transport probe, SRP info and proof, 2FA submission, token refresh, the requests the official client makes after a login (in its order, with either server list), the server listing, and the TLS handshake. The post-login goldens need real API responses to record, so `make parity-goldens` only refreshes them when `PARITY_UID` and `PARITY_TOKEN` hold a valid session.

Not covered, because it cannot match: a persistent configuration is registered with `Mode` and `DeviceName`, which the Linux client never sends. A session-only certificate (`--no-save`) uses the official body.

`HTTP_PROXY` and `HTTPS_PROXY` are honoured (HTTP proxies only), which is one deliberate difference from the official client; HTTPS is tunnelled, so the API sees identical bytes.

## License

GPL-3.0. See [LICENSE](LICENSE).
