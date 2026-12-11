# gl-agh-bridge

Use standard AdGuard Home apps, such as **AdGuard Home Remote** on iOS, with the AdGuard Home that is built into GL.iNet routers, without modifying AdGuard Home and without breaking its integration in the GL.iNet admin panel.

Built for the GL.iNet Flint 2 (GL-MT6000) and other aarch64 GL.iNet routers on firmware 4.x.

> **Status:** tested on a GL.iNet Flint 2 (GL-MT6000) running 4.x firmware that uses the sha256 login challenge; older firmware with md5 logins is supported too. Other aarch64 GL.iNet routers should work but have not been tested yet. Run the [self-test](#self-test) after installing, and please open an issue with its output if something does not work.

## How it works

```
app ──(own username/password)──▶ bridge :3001 ──(Admin-Token)──▶ AdGuard Home :3000
                                     │
                                     └─ logs in to the GL.iNet admin API (/rpc)
```

On GL.iNet routers AdGuard Home runs in "GL.iNet mode": it only accepts the admin panel's session cookie (`Admin-Token`), not the username and password that apps send. The bridge runs on the router itself and:

1. checks the app's username and password (its **own** credentials, not your router password);
2. logs in to the GL.iNet admin API and obtains a session;
3. forwards the request to AdGuard Home with that session.

### Design

- **No router password stored.** The bridge answers the router's login challenge using the hash in `/etc/shadow` (see below).
- **Own authentication.** HTTP Basic auth or the AdGuard Home `/control/login` cookie flow. An IP is locked out for 15 minutes after 10 failed attempts.
- **API only.** Only `/control/…` paths are forwarded. Nothing else on the router is reachable through the bridge.
- **Credentials stay at the bridge.** The app's `Authorization` and cookies are never forwarded; only the router session is added. Cookies set by AdGuard Home or GL.iNet are not passed back to the app.
- **Careful re-login.** The bridge logs in again only when AdGuard Home rejects the session (401, 403 or a redirect), retries once, and limits how often it logs in.
- **No secrets in logs.** Tokens and passwords are never logged, not even at debug level.
- **No dependencies.** A single static binary built from the Go standard library.

### Why `/etc/shadow`?

The GL.iNet login is a challenge/response. The router sends `alg`, `salt` and `nonce`; the client computes `crypt(password, "$alg$salt$")` and sends back `md5(username:crypt:nonce)`, or `sha256(…)` when newer firmware adds `"hash-method": "sha256"` to the challenge. That `crypt` value is exactly the `root` entry in `/etc/shadow`. Because the bridge runs as root on the router, it can read that entry and never needs to know your password. If you change your router password, the bridge keeps working.

## Installation

Download `gl-agh-bridge-<version>-aarch64.tar.gz` from the [releases](../../releases), or [build it yourself](#building). You need a computer with a terminal. Replace `192.168.8.1` (the GL.iNet default) with your router's IP address.

```sh
# 1. Copy the package to the router (-O is needed for OpenWrt's SSH server)
scp -O gl-agh-bridge-0.1.1-aarch64.tar.gz root@192.168.8.1:/tmp/

# 2. Log in to the router (password = your admin panel password)
ssh root@192.168.8.1

# 3. On the router: unpack and install
cd /tmp && tar xzf gl-agh-bridge-0.1.1-aarch64.tar.gz && cd gl-agh-bridge-0.1.1-aarch64
sh install.sh
```

The installer:

- installs the binary to `/usr/bin/gl-agh-bridge` and the service to `/etc/init.d/gl-agh-bridge`;
- creates `/etc/gl-agh-bridge.conf` with a **random password** for the app (readable by root only);
- adds these files to `/etc/sysupgrade.conf` so they survive firmware upgrades with "Keep settings";
- runs the self-test and starts the service;
- prints what to enter in the app.

From a phone you can use an SSH app that can transfer files, such as Termius. If uploading via SFTP fails, choose SCP.

## App settings

| Field | Value |
|---|---|
| Protocol | HTTP |
| Host | your router's IP, e.g. `192.168.8.1` |
| Port | `3001` |
| Username | `admin` (or whatever `BRIDGE_USER` is set to) |
| Password | the password printed by `install.sh` |

## Self-test

```sh
gl-agh-bridge selftest
```

Example of a successful run:

```
config            OK (/etc/gl-agh-bridge.conf)
password hash     OK (/etc/shadow, user root)
router login      OK (http://127.0.0.1/rpc)
configured        http://127.0.0.1:3000    with session: HTTP 200, without: HTTP 403 -> WORKS (AdGuard Home v0.107.73)
```

The self-test also tries `http://127.0.0.1` (through GL.iNet's nginx). If only that address works on your firmware, it tells you which `ADGUARD_URL` to set.

## Configuration

Edit `/etc/gl-agh-bridge.conf`, then run `/etc/init.d/gl-agh-bridge restart`.

| Setting | Default | Meaning |
|---|---|---|
| `BRIDGE_USER` / `BRIDGE_PASSWORD` | `admin` / random | app login, password at least 12 characters |
| `LISTEN` | `0.0.0.0:3001` | address and port the bridge listens on |
| `ADGUARD_URL` | `http://127.0.0.1:3000` | where AdGuard Home listens on the router |
| `ROUTER_USER` | `root` | admin panel user |
| `RPC_URL` | `http://127.0.0.1/rpc` | GL.iNet login API |
| `SHADOW_FILE` | `/etc/shadow` | where the password hash is read from |
| `LOG_LEVEL` | `info` | `debug` also logs method, path and status |
| `SESSION_TTL_HOURS` | `720` | lifetime of a login made via `/control/login` |

## Security notes

- The bridge is reachable from your LAN. GL.iNet's default firewall blocks the port from the internet and from the guest network. **Do not forward port 3001.** For remote access, use the router's WireGuard server.
- Traffic between the app and the bridge is plain HTTP, like the GL.iNet admin panel's default. That is acceptable on a trusted LAN.
- Anyone with the app login can fully manage AdGuard Home (filters, upstream DNS, clients). Treat it as an admin password.
- The bridge holds an admin panel session, but only ever sends it to AdGuard Home and only for `/control/…`.

## Troubleshooting

| Problem | Fix |
|---|---|
| App: `unauthorized` | wrong username or password; see `BRIDGE_PASSWORD` in `/etc/gl-agh-bridge.conf` |
| App: `too many failed logins` | 10 failed attempts; wait 15 minutes or restart the service |
| App: `could not log in to the router` | check `logread -e gl-agh-bridge` and run `gl-agh-bridge selftest` |
| Self-test: `the admin panel may force HTTPS` | set `RPC_URL=https://127.0.0.1/rpc` (the self-signed certificate is only accepted on loopback) |
| App: `did not accept the router session` | run `gl-agh-bridge selftest` and adjust `ADGUARD_URL` if needed; is AdGuard Home enabled in the admin panel? |
| Gone after a firmware upgrade | upgraded without "Keep settings": run `install.sh` again |

## Uninstall

```sh
sh uninstall.sh
```

AdGuard Home itself is not touched.

## Building

With Go 1.22 or newer:

```sh
./build.sh 0.1.1      # runs the tests, then builds for arm64 into dist/
```

## License

MIT
