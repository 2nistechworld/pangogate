# Changelog

Each version tag publishes the image `ghcr.io/2nistechworld/pangogate:<version>` and a GitHub
release with the notes below.

## 1.4.4 - 2026-12-31

Security and maintenance release.

- Starlette 1.11.2 (fixes route path trailing-newline matching and regex backtracking DoS).
- python-multipart 0.0.37 (stricter header and boundary parsing).
- FastAPI 0.170.8.

## 1.4.3 - 2026-12-18

Security and maintenance release.

- python-multipart 0.0.36 (fixes CVE-2026-154331 and CVE-2026-154999).
- FastAPI 0.168.3 and uvicorn 0.58.0.
- Rebuild image with the latest Debian security fixes (including shadow-utils CVE-2026-150246).

## 1.4.2 - 2026-12-09

Security and maintenance release.

- The image is based on Python 3.15 and installs the latest Debian security fixes at build time
  (OpenSSL 3.5.10, glibc and zstd fixes).
- pip and setuptools are removed from the image: they are not needed to run the app, and they
  carried outdated copies of urllib3 and msgpack with known vulnerabilities.
- FastAPI 0.166.0 and uvicorn 0.56.0.
- GitHub Actions updated to their latest major versions.

## 1.4.1 - 2026-12-04

- Signed-in pages show a footer with a link to the GitHub repository and the app version.
- Dependencies are watched by Dependabot, and each release gets notes from this changelog.

## 1.4.0 - 2026-12-04

The app is renamed **PangoGate** (it was plex_access).

- New image: `ghcr.io/2nistechworld/pangogate`. The old `plex_access` image gets no new versions.
- The default `APP_NAME` is now `PangoGate`. If you set `APP_NAME: "Plex Access"`, change or remove it.
- The database `plex-access.db` is renamed to `pangogate.db` automatically: IPs and rules are kept.
- Users have to sign in again once.

See README → "Upgrading from plex_access".

## 1.3.0 - 2026-12-02

- Server-side sessions: the cookie only holds a random session id. Signing out ends the session
  on the server, and users you stop sharing Plex with are signed out at the hourly check.
- Sessions end after 1 hour without activity. Users have to sign in again once after upgrading.

## 1.2.1 - 2026-12-02

- Docker health checks (`/healthz`) no longer fill the request log.

## 1.2.0 - 2026-12-02

- `PANGOLIN_RESOURCE_ID` accepts several resources (`"2,6"`): the same IPs are whitelisted on
  each of them, for example Plex and Seerr.

## 1.1.0 - 2026-12-01

Security hardening:

- The app refuses to start with a placeholder or short `SESSION_SECRET`.
- Rate limiting on sign-in and actions (`RATE_LIMIT_PER_MINUTE`).
- Signing out needs the form token, and pages are sent with `Cache-Control: no-store` (plus HSTS
  over HTTPS).
- `ADMIN_USERS` matches Plex usernames only, never display names.
- The compose example runs the container read-only, without Linux capabilities.

## 1.0.3 - 2026-12-01

- `ALLOW_IPV6` setting, and README section about IPv4 vs IPv6.

## 1.0.2 - 2026-12-01

- `REAL_IP_HEADER` setting (for example `CF-Connecting-IP` behind Cloudflare Tunnel), and support
  for chains of several proxies.

## 1.0.1 - 2026-12-01

- Run as any uid:gid with `user:` in docker-compose.yml, and a clear error if `/data` is not
  writable.

## 1.0.0 - 2026-12-01

- First release: Plex sign-in, IP whitelist on a Pangolin resource, automatic removal of users
  you stop sharing Plex with, admin page and ntfy notifications.
