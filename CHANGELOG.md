# Changelog

Each version tag publishes the image `ghcr.io/2nistechworld/pangogate:<version>` and a GitHub
release with the notes below.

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
