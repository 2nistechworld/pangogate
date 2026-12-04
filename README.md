# PangoGate

Let your Plex users open your Plex server through [Pangolin](https://github.com/fosrl/pangolin)
**only from IP addresses they have authorized themselves**, by signing in with their Plex account.

Plex apps on TVs, consoles and streaming sticks can't go through Pangolin's login page.
The usual workaround is to leave the Plex resource open, or allow whole countries.
This app gives you a whitelist instead:

1. A user opens a small web page and **signs in with Plex**.
2. The app checks with plex.tv that this account **has access to your Plex server**.
3. The user clicks **Authorize this connection**: the app adds an `ACCEPT / IP` rule for
   their public IP on your Plex resource in Pangolin, through the Pangolin Integration API.
4. Everyone else gets Pangolin's login page, as before (or is blocked outright, if you prefer).

> Not affiliated with Plex Inc. or Fossorial (Pangolin).

| Before signing in | After signing in with Plex |
|---|---|
| ![Landing page: sign in with Plex](docs/screenshots/landing.png) | ![Signed-in page: current IP, authorize button and authorized IPs](docs/screenshots/signed-in.png) |

## Features

- **Sign in with Plex** on Plex's own sign-in page (the same one other Plex apps use), then
  come back to the app. There is no code to type, and passwords are never seen by the app. The
  sign-in request is started from the visitor's browser, so plex.tv never shows them your
  server's IP (when JavaScript is off, the server starts it instead).
- Only accounts your server is shared with (friends and Plex Home members) can use it.
- Up to `MAX_IPS_PER_USER` IPs per user (default 3); a new one replaces the least recently used.
- **Automatic removal**: stop sharing Plex with someone and their IPs are removed at the next sync.
- Users on the same IP share one rule; rules you created by hand are never touched.
- Admin page for the server owner: all IPs, remove buttons, and a check of your Pangolin rules
  (rules in the wrong order, missing IPv6 block, country rules still open…).
- **Several resources**: the same IPs can be whitelisted on other Pangolin resources too
  (e.g. Overseerr/Jellyseerr next to Plex).
- Re-syncs with Pangolin every hour. Deleting one of its rules in Pangolin removes that IP from the app too.
- Optional [ntfy](https://ntfy.sh) notifications for every change.
- Small: one Python container, SQLite, no JavaScript.

## Requirements

- Pangolin with the **Integration API** enabled, and Plex exposed as a Pangolin HTTP resource.
- Docker on a machine that can reach both the Pangolin Integration API and your Plex server
  (usually your home server, next to Plex and Newt).

## Setup

### 1. Enable the Pangolin Integration API

In Pangolin's `config/config.yml`:

```yaml
flags:
  enable_integration_api: true
```

Restart Pangolin. The API listens on port `3003` inside the Pangolin container.

- **App on the same Docker host as Pangolin**: use `http://pangolin:3003/v1` on the Pangolin
  network. Nothing needs to be exposed.
- **App elsewhere (e.g. at home)**: expose the API with Traefik on its own hostname, and
  restrict it to your home IP. In `config/traefik/dynamic_config.yml`:

  ```yaml
  http:
    middlewares:
      home-only:
        ipAllowList:
          sourceRange:
            - "203.0.113.45/32"   # the public IP the app connects from
    routers:
      int-api-router:
        rule: "Host(`api.example.com`)"
        service: int-api-service
        entryPoints: [websecure]
        middlewares: [home-only]
        tls:
          certResolver: letsencrypt
    services:
      int-api-service:
        loadBalancer:
          servers:
            - url: "http://pangolin:3003"
  ```

  Check: `https://api.example.com/v1/docs` loads from home and returns `403` from mobile data.

### 2. Create an API key

Pangolin dashboard → your organization → **API Keys**. Give it only:

- Resource Rule: **List Resource Rules**, **Create Resource Rule**, **Delete Resource Rule**
- Resource: **Get Resource** (and **List Resources** to find your Plex resource's ID)

Find the ID of your Plex resource:

```bash
curl -s -H "Authorization: Bearer YOUR_API_KEY" https://api.example.com/v1/org/YOUR_ORG_ID/resources
```

On the Plex resource, open **Rules** and make sure rules are **enabled**.

### 3. Run the app

All settings, including the API key and tokens, are environment variables in
`docker-compose.yml`. The app keeps no secrets on disk.

```bash
mkdir pangogate && cd pangogate
curl -L -o docker-compose.yml \
  https://raw.githubusercontent.com/2nistechworld/pangogate/main/docker-compose.example.yml
chmod 600 docker-compose.yml          # it contains your secrets
openssl rand -hex 32                  # paste the result into SESSION_SECRET
nano docker-compose.yml               # see "Configuration" below
mkdir -p data && sudo chown 10001:10001 data   # the default container user, see below
docker compose up -d
docker compose logs -f
```

The log shows your Plex server ID and any configuration warnings. The SQLite database is
created in `./data`.

**Choosing the user the app runs as.** By default the container runs as uid/gid `10001`.
To have the files in `./data` owned by one of your users instead, set `user:` in
`docker-compose.yml` and give that user the folder:

```yaml
    user: "1000:1000"        # find yours with: id -u; id -g
```
```bash
sudo chown -R 1000:1000 data
docker compose up -d
```

`user: "0:0"` runs as root; it works, but a non-root user is safer. If the folder doesn't
belong to the chosen user, the app stops at startup and the log gives the `chown` command to run.

### 4. Publish the page through Pangolin

Create a new **HTTP resource** in Pangolin, e.g. `access.example.com`, pointing to the app
(`http://<host>:8080`):

- Turn **Pangolin authentication off** for this resource. The page is protected by Plex sign-in.
- Set `PUBLIC_URL: "https://access.example.com"` in `docker-compose.yml`.
- Set `TRUSTED_PROXIES` to the address the app sees for requests coming through Pangolin
  (with Newt, the LAN IP of the Newt host). Only that address is allowed to tell the app the
  visitor's real IP; check the app log (`docker compose logs`) to find it.

Check: open the page from your phone on mobile data. It must show your **mobile** IP, not a
private `192.168.x.x` / `10.x.x.x` address.

#### Other ways to publish the page

The page doesn't have to go through Pangolin. Whatever is in front of it, `TRUSTED_PROXIES`
must contain **every proxy between the visitor and the app** (the app reads the visitor's IP
only from requests coming from these addresses):

| Setup | `TRUSTED_PROXIES` | `REAL_IP_HEADER` |
|---|---|---|
| Pangolin → Newt → app | LAN IP of the Newt host, e.g. `192.168.1.10/32` | *(empty)* |
| Reverse proxy (Traefik, nginx…) on the same Docker host → app | the Docker network shared with the proxy, e.g. `172.20.0.0/16` | *(empty)* |
| Cloudflare Tunnel (`cloudflared`) → Traefik → app | the Docker network of `cloudflared` and Traefik, e.g. `172.20.0.0/16` | `CF-Connecting-IP` |

Find a container's network subnet with:

```bash
docker network inspect <network> -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}'
```

How the IP is found, for requests from a trusted proxy: `REAL_IP_HEADER` if set, else
`X-Forwarded-For` read from right to left, skipping trusted proxies (so a fake
`X-Forwarded-For` sent by the visitor is ignored), else `X-Real-IP`.

With `REAL_IP_HEADER`, make sure the app and the proxy in front of it **can only be reached
through that path** (for Cloudflare: through the tunnel), or someone could send the header
themselves. Without Cloudflare's header, you can instead tell Traefik to trust `cloudflared`
(`--entrypoints.websecure.forwardedHeaders.trustedIPs=<cloudflared network>`) and leave
`REAL_IP_HEADER` empty.

#### Example: Traefik with Docker labels

The app joins Traefik's Docker network and gets its route from labels. No `ports:` are needed:
Traefik reaches the app on that network, so nothing can bypass Traefik.

```yaml
name: pangogate
services:
  pangogate:
    image: ghcr.io/2nistechworld/pangogate:latest
    container_name: pangogate
    restart: unless-stopped
    environment:
      PUBLIC_URL: "https://access.example.com"
      TRUSTED_PROXIES: "172.20.0.0/16"        # subnet of the "proxy" network below
      REAL_IP_HEADER: "CF-Connecting-IP"      # only behind Cloudflare, else ""
      # ... the other settings from docker-compose.example.yml
    volumes:
      - ./data:/data
    networks:
      - proxy
    labels:
      - traefik.enable=true
      - traefik.http.routers.pangogate.rule=Host(`access.example.com`)
      - traefik.http.routers.pangogate.entrypoints=web-secure
      - traefik.http.routers.pangogate.tls.certresolver=myresolver
      - traefik.http.services.pangogate.loadbalancer.server.port=8080

networks:
  proxy:
    external: true          # the network your Traefik container is on
```

- Replace `web-secure` and `myresolver` with the entrypoint and certificate resolver names
  from **your** Traefik configuration, and `proxy` with the name of Traefik's network.
- If Traefik isn't set to `exposedByDefault=false`, `traefik.enable=true` is optional but harmless.
- Get the subnet for `TRUSTED_PROXIES` with
  `docker network inspect proxy -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}'`.

### 5. Plex token (automatic removal) and admin access

To remove the IPs of people you stop sharing with, the app reads your sharing list with the
**server owner's Plex token**. Find it as explained in Plex's support article
[Finding an authentication token / X-Plex-Token](https://support.plex.tv/articles/204059436-finding-an-authentication-token-x-plex-token/)
(Plex Web → any movie → ⋯ → *Get Info* → *View XML*: the token is at the end of the URL),
put it in `PLEX_TOKEN`, then `docker compose up -d`. Without it everything else works, and the
admin page reminds you that automatic removal is off.

Then sign in to the page with the owner's Plex account: you are admin (see **Admin →**).

### 6. Add the whitelist to your Plex resource

Keep **Pangolin authentication on** for the Plex resource. The rules the app creates let
authorized IPs *skip* Pangolin's login (which Plex apps can't use), and everyone else still gets
the Pangolin login page. Nobody loses access while your users authorize their IPs.

Pangolin → Plex resource → **Rules**:

| Priority | Action | Match | Value | |
|---|---|---|---|---|
| 1–99 | *(free)* | | | your own manual rules, e.g. a friend's fixed IP |
| 100–899 | ACCEPT | IP | *managed by the app* | |

Remove any `ACCEPT COUNTRY` rules: they let everyone in those countries skip the login too. In
the app, **Admin → Re-sync & re-check** should say *No issues found*.

**Alternative: block everyone else completely.** Turn Pangolin authentication **off** for the
Plex resource and add `DROP` rules after the app's range:

| Priority | Action | Match | Value | |
|---|---|---|---|---|
| 1000 | DROP | CIDR | `0.0.0.0/0` | block every other IPv4 |
| 1001 | DROP | CIDR | `::/0` | block every other IPv6 |

Unauthorized visitors then get no login page at all. Do this **after** your users have
authorized their IPs, or they will lose access until they do.

#### Whitelisting on several resources

To let the same users reach other services the same way (for example Overseerr or
Jellyseerr next to Plex), list their resource IDs: `PANGOLIN_RESOURCE_ID: "2,6"`.

- Each authorized IP gets an `ACCEPT / IP` rule on **every** listed resource. Removing,
  replacing or revoking an IP removes it everywhere.
- Adding a resource to the list: at the next sync (at startup, every hour, or **Admin →
  Re-sync**), the IPs already authorized are added to it.
- Removing a resource from the list: the app deletes the rules it created there.
- Deleting one of the app's rules by hand on any resource removes that IP from the app, and so
  from the other resources too.
- Set up the rules of each resource as in step 6: the same priority range
  (`RULE_PRIORITY_MIN`–`MAX`) is used on all of them. The admin page checks each one and names
  the resource in its warnings.
- Who can sign in is still decided by access to your Plex server.

### 7. Plex settings

Plex apps must connect through Pangolin: Plex → Settings → Network →
**Custom server access URLs** → `https://plex.example.com:443`.

## Configuration

All settings are environment variables, set in `docker-compose.yml`
(see [`docker-compose.example.yml`](docker-compose.example.yml)).

| Variable | Default | Description |
|---|---|---|
| `PUBLIC_URL` | *required* | Public URL of the page, e.g. `https://access.example.com` |
| `PANGOLIN_API_URL` | *required* | Integration API base URL, ending in `/v1` |
| `PANGOLIN_API_KEY` | *required* | Pangolin API key |
| `SESSION_SECRET` | random | Signs session cookies (`openssl rand -hex 32`, 32 characters minimum: the app refuses to start with a placeholder like `CHANGE_ME`); if unset, users are signed out at each restart |
| `PANGOLIN_RESOURCE_ID` | *required* | ID of the Plex resource in Pangolin. Several resources, comma separated: `2,6` (see *Whitelisting on several resources*) |
| `PLEX_URL` | | Local Plex URL, used to read the server ID |
| `PLEX_SERVER_ID` | | Plex `machineIdentifier`, instead of `PLEX_URL` |
| `TRUSTED_PROXIES` | private ranges | Proxies allowed to tell the app the visitor's IP (see *Other ways to publish the page*) |
| `REAL_IP_HEADER` | | Header holding the visitor's IP, e.g. `CF-Connecting-IP` behind Cloudflare |
| `ALLOW_IPV6` | `true` | `false` refuses visitors connected over IPv6 (see *IPv4 vs IPv6*) |
| `MAX_IPS_PER_USER` | `3` | IPs per user |
| `RULE_PRIORITY_MIN` / `MAX` | `100` / `899` | Priority range of the whitelist rules |
| `REVOKE_UNSHARED` | `true` | Remove IPs of users no longer shared with |
| `PLEX_TOKEN` | | Plex token of the server owner, needed for automatic removal |
| `ADMIN_USERS` | | Extra admins, Plex usernames, comma separated |
| `RATE_LIMIT_PER_MINUTE` | `20` | Requests per minute per visitor IP (sign-in) and per signed-in user (actions); `0` = off |
| `NTFY_URL` / `NTFY_TOPIC` / `NTFY_TOKEN` | `https://ntfy.sh` / *off* / | Notifications. On public ntfy.sh, anyone who knows the topic can read it: use a random one (`openssl rand -hex 16`) and/or a token |
| `RECONCILE_MINUTES` | `60` | Sync interval with Pangolin and Plex |
| `APP_NAME` | `PangoGate` | Page title and Plex device name |
| `TZ` | `UTC` | Time zone for displayed dates |

The SQLite database in `/data` holds who authorized which IP and the matching Pangolin rule
IDs, no secrets. Back it up with the rest of your Docker volumes.

## Upgrading from plex_access

This app used to be called **plex_access**. To move an existing install to PangoGate:

1. In your `docker-compose.yml`, change the image to `ghcr.io/2nistechworld/pangogate:latest`
   (new versions are only published under this name). You can also rename the service and
   `container_name`, and the Traefik router names if you use labels.
2. If you set `APP_NAME: "Plex Access"`, change or remove it (the default is now `PangoGate`).
3. Run `docker compose up -d`. Keep the same `./data` folder: the database is renamed from
   `plex-access.db` to `pangogate.db` automatically, and the authorized IPs and Pangolin rules
   are kept. Users have to sign in again once.

## Good to know

- **Users must open the page from the network they watch on** (e.g. their home Wi-Fi). Opened
  on mobile data, it would authorize the carrier's IP, which is often shared with many other
  customers (CGNAT).
- **Dynamic IPs**: when a user's provider changes their IP, Plex stops working for them until
  they visit the page again. It takes a few seconds.
- **IPv4 vs IPv6**: see the section below.
- **Revocation** runs at each sync (every `RECONCILE_MINUTES`). If plex.tv can't be reached,
  nobody is removed.
- Plex's own login still protects your media: the whitelist only decides who can reach it.

### IPv4 vs IPv6

The IP the page sees must be the one the Plex apps use. A device with both IPv4 and IPv6 can
reach the page over IPv6 while Plex is reached over IPv4 (for example if your Pangolin server
has no IPv6): the IPv6 that gets authorized is then useless. The app can't find the visitor's
IPv4 by itself: when they connect over IPv6, their IPv4 never reaches it.

- **Serve the page over IPv4 only**: publish its hostname with an `A` record and no `AAAA`
  record. A Pangolin server without IPv6 does this already.
- **Behind Cloudflare** (proxied DNS or Cloudflare Tunnel), Cloudflare publishes an IPv6
  address for every proxied hostname. Turn it off for the zone with **Network → IPv6
  Compatibility**; if that switch is greyed out on your plan, use the API with a token that has
  *Zone Settings: Edit* (the Zone ID is on the domain's Overview page):

  ```bash
  curl -X PATCH "https://api.cloudflare.com/client/v4/zones/<ZONE_ID>/settings/ipv6" \
    -H "Authorization: Bearer <API_TOKEN>" -H "Content-Type: application/json" \
    --data '{"value":"off"}'
  ```

  This applies to every proxied hostname of the zone. Don't use Cloudflare's *Pseudo IPv4*:
  it replaces the IPv6 with a made-up address, not the visitor's real IPv4.
- **Safety net**: `ALLOW_IPV6: "false"` makes the app refuse visitors connected over IPv6, with a
  message asking them to use an IPv4 connection, instead of authorizing an address that won't
  work.

## Security

- Keep `PANGOLIN_API_KEY` limited to the permissions above, and the Integration API restricted
  to the app's IP.
- Secrets (`PANGOLIN_API_KEY`, `PLEX_TOKEN`, `SESSION_SECRET`, `NTFY_TOKEN`) only come from
  environment variables: keep `docker-compose.yml` private (`chmod 600`) and never commit it.
  The container runs as a non-root user by default (uid `10001`, or the one you set with `user:`).
  The example compose file also makes it read-only, drops all Linux capabilities and blocks
  privilege escalation.
- Notifications contain Plex usernames and IP addresses. On public `ntfy.sh` a topic is readable
  by anyone who knows its name, so use a long random topic (`openssl rand -hex 16`), an access
  token, or your own ntfy server.
- Sessions are kept on the server: the cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, signed)
  only holds a random session id, and the database stores just a hash of it. Signing out ends
  the session on the server, so a copied cookie stops working at once. A user you stop sharing
  Plex with is signed out at the next hourly check, and a session ends after 1 hour without
  activity. Forms carry a CSRF token, and the page sends a strict Content-Security-Policy: the only script allowed is
  the app's own `/static/login.js`, which may only talk to the app and `https://plex.tv`.
  Pages are sent with `Cache-Control: no-store`, plus HSTS when `PUBLIC_URL` uses `https://`.
- Sign-in and actions are rate limited (`RATE_LIMIT_PER_MINUTE`), so the page can't be used to
  flood plex.tv or Pangolin. Admin rights come from server ownership or a Plex *username* listed
  in `ADMIN_USERS`, never from a display name.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pytest -q                                # offline tests, no network needed

# against a real Pangolin (creates and deletes 192.0.2.x test rules only)
PANGOLIN_API_URL=... PANGOLIN_API_KEY=... PANGOLIN_RESOURCE_ID=... python -I tests/live_check.py
```

Pushing a tag `vX.Y.Z` builds and publishes the image `ghcr.io/2nistechworld/pangogate`
(`linux/amd64` and `linux/arm64`) with the tags `X.Y.Z`, `X.Y` and `latest`. Every push to
`main` publishes `edge`.

Before tagging, add a `## X.Y.Z - date` section to [CHANGELOG.md](CHANGELOG.md): the tag's
GitHub release is created from it (the release step fails if the section is missing).
Dependabot opens weekly pull requests for Python, Docker and GitHub Actions updates.

## License

[MIT](LICENSE)
