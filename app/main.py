"""PangoGate - let Plex users whitelist their public IP on a Pangolin resource.

Flow: user signs in with Plex -> we check they can access our Plex server ->
they click "Authorize this connection" -> we add an ACCEPT/IP rule on the
Pangolin resource (max N IPs per user; the oldest is replaced).
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import secrets
import sqlite3
import time
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("pangogate")
APP_VERSION = os.environ.get("APP_VERSION", "dev")
REPO_URL = "https://github.com/2nistechworld/pangogate"


class HideHealthChecks(logging.Filter):
    """Keep the Docker health check (GET /healthz every 30 s) out of the request log."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args if isinstance(record.args, tuple) else ()
        path = str(args[2]) if len(args) >= 3 else record.getMessage()
        return not path.split("?")[0].endswith("/healthz")


# uvicorn sets up its loggers before importing the app, so this filter stays in place
logging.getLogger("uvicorn.access").addFilter(HideHealthChecks())


def _transport() -> httpx.AsyncHTTPTransport:
    """Retry failed connections (DNS errors, refused, connect timeouts).

    Safe for every method: nothing has been sent when a connection fails.
    """
    return httpx.AsyncHTTPTransport(retries=3)


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------
def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


class Settings:
    def __init__(self) -> None:
        self.public_url = _env("PUBLIC_URL").rstrip("/")
        self.pangolin_url = _env("PANGOLIN_API_URL").rstrip("/")
        self.pangolin_key = _env("PANGOLIN_API_KEY")
        # One or more Pangolin resources to whitelist on, e.g. "2" or "2,6"
        ids = [int(x) for x in _env("PANGOLIN_RESOURCE_ID").replace(" ", "").split(",") if x and x != "0"]
        self.resource_ids = list(dict.fromkeys(ids))
        self.resource_id = self.resource_ids[0] if self.resource_ids else 0
        self.plex_url = _env("PLEX_URL").rstrip("/")
        self.plex_server_id = _env("PLEX_SERVER_ID")
        self.max_ips = int(_env("MAX_IPS_PER_USER", "3"))
        self.prio_min = int(_env("RULE_PRIORITY_MIN", "100"))
        self.prio_max = int(_env("RULE_PRIORITY_MAX", "899"))
        self.trusted_proxies = [
            ipaddress.ip_network(c.strip(), strict=False)
            for c in _env(
                "TRUSTED_PROXIES", "127.0.0.1/32,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
            ).split(",")
            if c.strip()
        ]
        # Header holding the visitor's IP, set by the proxy in front (e.g. CF-Connecting-IP
        # for Cloudflare). Empty: use X-Forwarded-For, then X-Real-IP.
        self.real_ip_header = _env("REAL_IP_HEADER")
        # false: refuse IPv6 visitors (useful when Plex is only reachable over IPv4)
        self.allow_ipv6 = _env("ALLOW_IPV6", "true").lower() in ("1", "true", "yes", "on")
        self.admins ={u.strip().lower() for u in _env("ADMIN_USERS").split(",") if u.strip()}
        self.data_dir = Path(_env("DATA_DIR", "/data"))
        self.ntfy_url = _env("NTFY_URL", "https://ntfy.sh").rstrip("/")
        self.ntfy_topic = _env("NTFY_TOPIC")
        self.ntfy_token = _env("NTFY_TOKEN")
        self.app_name = _env("APP_NAME", "PangoGate")
        self.reconcile_minutes = int(_env("RECONCILE_MINUTES", "60"))
        # Requests per minute per visitor IP (sign-in) and per user (actions); 0 = off
        self.rate_limit = int(_env("RATE_LIMIT_PER_MINUTE", "20"))
        # Owner token used to read the sharing list; captured at owner sign-in if not set
        self.plex_owner_token = _env("PLEX_TOKEN")
        self.revoke_unshared = _env("REVOKE_UNSHARED", "true").lower() in ("1", "true", "yes", "on")

    def missing(self) -> list[str]:
        req = {
            "PUBLIC_URL": self.public_url,
            "PANGOLIN_API_URL": self.pangolin_url,
            "PANGOLIN_API_KEY": self.pangolin_key,
            "PANGOLIN_RESOURCE_ID": self.resource_id,
        }
        out = [k for k, v in req.items() if not v]
        if not (self.plex_url or self.plex_server_id):
            out.append("PLEX_URL or PLEX_SERVER_ID")
        return out


settings = Settings()


# --------------------------------------------------------------------------
# Storage (SQLite)
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    user_id    TEXT NOT NULL,
    username   TEXT NOT NULL,
    plex_id    INTEGER,
    ip         TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (user_id, ip)
);
-- Pangolin rules created by this app: one per resource and IP, shared by users on the
-- same IP. resource_id 0 = rule from a version that managed a single resource, matched
-- to its resource at the next sync.
CREATE TABLE IF NOT EXISTS rules (
    resource_id INTEGER NOT NULL,
    ip          TEXT NOT NULL,
    rule_id     INTEGER NOT NULL,
    PRIMARY KEY (resource_id, ip)
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
-- Signed-in sessions. The cookie only carries a random id, stored here as a SHA-256
-- hash: deleting a row signs that browser out at once (logout, user revoked).
CREATE TABLE IF NOT EXISTS sessions (
    sid_hash   TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    plex_id    INTEGER,
    name       TEXT NOT NULL,
    admin      INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
"""

SESSION_TTL = 3600  # seconds without activity before a session ends


class Store:
    def __init__(self, path: Path | str) -> None:
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(entries)")}
        rule_cols = {r["name"] for r in self.db.execute("PRAGMA table_info(rules)")}
        with self.db:
            if "resource_id" not in rule_cols:  # databases from versions with a single resource
                self.db.execute("ALTER TABLE rules RENAME TO rules_v1")
                self.db.execute("CREATE TABLE rules (resource_id INTEGER NOT NULL, ip TEXT NOT NULL, "
                                "rule_id INTEGER NOT NULL, PRIMARY KEY (resource_id, ip))")
                self.db.execute("INSERT INTO rules (resource_id, ip, rule_id) SELECT 0, ip, rule_id FROM rules_v1")
                self.db.execute("DROP TABLE rules_v1")
            if "plex_id" not in cols:  # databases created by the first version
                self.db.execute("ALTER TABLE entries ADD COLUMN plex_id INTEGER")
            # Secrets live in environment variables only: drop a token saved by older versions
            self.db.execute("DELETE FROM kv WHERE k='owner_token'")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def kv_get(self, k: str) -> str | None:
        row = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return row["v"] if row else None

    def kv_set(self, k: str, v: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (k, v))

    # entries
    def user_entries(self, user_id: str) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM entries WHERE user_id=? ORDER BY last_seen ASC", (user_id,)
        ).fetchall()

    def all_entries(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT e.*, (SELECT group_concat(r.rule_id, ', ') FROM rules r WHERE r.ip = e.ip) AS rule_id "
            "FROM entries e ORDER BY lower(e.username), e.last_seen DESC"
        ).fetchall()

    def entry(self, user_id: str, ip: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM entries WHERE user_id=? AND ip=?", (user_id, ip)
        ).fetchone()

    def add_entry(self, user_id: str, username: str, ip: str, now: int,
                  plex_id: int | None = None) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO entries (user_id, username, plex_id, ip, created_at, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, username, plex_id, ip, now, now),
            )

    def touch(self, user_id: str, username: str, ip: str, now: int,
              plex_id: int | None = None) -> None:
        with self.db:
            self.db.execute(
                "UPDATE entries SET last_seen=?, username=?, plex_id=COALESCE(?, plex_id) "
                "WHERE user_id=? AND ip=?",
                (now, username, plex_id, user_id, ip),
            )

    def users(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT user_id, MAX(username) AS username, MAX(plex_id) AS plex_id "
            "FROM entries GROUP BY user_id"
        ).fetchall()

    def del_entry(self, user_id: str, ip: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM entries WHERE user_id=? AND ip=?", (user_id, ip))

    def ip_in_use(self, ip: str) -> bool:
        return self.db.execute("SELECT 1 FROM entries WHERE ip=? LIMIT 1", (ip,)).fetchone() is not None

    def distinct_ips(self) -> list[str]:
        return [r["ip"] for r in self.db.execute("SELECT DISTINCT ip FROM entries")]

    # sessions
    @staticmethod
    def _sid_hash(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()

    def new_session(self, user: dict, now: int) -> str:
        sid = secrets.token_urlsafe(32)
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            self.db.execute(
                "INSERT INTO sessions (sid_hash, user_id, plex_id, name, admin, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (self._sid_hash(sid), user["id"], user.get("plex_id"), user["name"],
                 int(bool(user.get("admin"))), now, now + SESSION_TTL))
        return sid

    def session_user(self, sid: str, now: int) -> dict | None:
        """The signed-in user for this session id, or None if unknown or expired.
        Each use extends the session (written at most once a minute)."""
        h = self._sid_hash(sid)
        row = self.db.execute("SELECT * FROM sessions WHERE sid_hash=? AND expires_at > ?", (h, now)).fetchone()
        if not row:
            return None
        if row["expires_at"] - now < SESSION_TTL - 60:
            with self.db:
                self.db.execute("UPDATE sessions SET expires_at=? WHERE sid_hash=?", (now + SESSION_TTL, h))
        return {"id": row["user_id"], "plex_id": row["plex_id"], "name": row["name"], "admin": bool(row["admin"])}

    def end_session(self, sid: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE sid_hash=?", (self._sid_hash(sid),))

    def end_sessions_not_in(self, allowed_plex_ids: set[int], now: int) -> list[str]:
        """Sign out users whose Plex account is no longer allowed; returns their names."""
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            rows = self.db.execute("SELECT sid_hash, plex_id, name FROM sessions").fetchall()
            gone = [r for r in rows if r["plex_id"] is not None and r["plex_id"] not in allowed_plex_ids]
            self.db.executemany("DELETE FROM sessions WHERE sid_hash=?", [(r["sid_hash"],) for r in gone])
        return sorted({r["name"] for r in gone})

    def session_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    # rules
    def rule_for(self, rid: int, ip: str) -> int | None:
        row = self.db.execute("SELECT rule_id FROM rules WHERE resource_id=? AND ip=?", (rid, ip)).fetchone()
        return row["rule_id"] if row else None

    def all_rules(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM rules").fetchall()

    def rules_on(self, rid: int) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM rules WHERE resource_id=?", (rid,)).fetchall()

    def rules_for_ip(self, ip: str) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM rules WHERE ip=?", (ip,)).fetchall()

    def set_rule(self, rid: int, ip: str, rule_id: int) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO rules (resource_id, ip, rule_id) VALUES (?, ?, ?)",
                            (rid, ip, rule_id))

    def del_rule(self, rid: int, ip: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM rules WHERE resource_id=? AND ip=?", (rid, ip))


# --------------------------------------------------------------------------
# Pangolin Integration API
# --------------------------------------------------------------------------
class PangolinError(Exception):
    def __init__(self, msg: str, status: int = 0) -> None:
        super().__init__(msg)
        self.status = status


class Pangolin:
    def __init__(self, base_url: str, api_key: str, resource_id: int) -> None:
        self.rid = resource_id
        self.http = httpx.AsyncClient(
            transport=_transport(),
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            timeout=20,
        )

    def for_resource(self, rid: int) -> "Pangolin":
        """Client for another resource, sharing this one's connection (close this one only)."""
        other = Pangolin.__new__(Pangolin)
        other.rid, other.http = rid, self.http
        return other

    async def close(self) -> None:
        await self.http.aclose()

    async def _req(self, method: str, path: str, **kw):
        try:
            r = await self.http.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise PangolinError(f"{method} {path}: {e.__class__.__name__}: {e}") from e
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code >= 400 or body.get("success") is False:
            msg = body.get("message") or r.text[:200]
            raise PangolinError(f"{method} {path}: HTTP {r.status_code}: {msg}", r.status_code)
        return body.get("data")

    async def get_resource(self) -> dict:
        return await self._req("GET", f"/resource/{self.rid}")

    async def list_rules(self) -> list[dict]:
        return (await self._req("GET", f"/resource/{self.rid}/rules"))["rules"]

    async def create_ip_rule(self, ip: str, priority: int) -> int:
        data = await self._req(
            "PUT",
            f"/resource/{self.rid}/rule",
            json={"action": "ACCEPT", "match": "IP", "value": ip, "priority": priority, "enabled": True},
        )
        return int(data["ruleId"])

    async def delete_rule(self, rule_id: int) -> None:
        try:
            await self._req("DELETE", f"/resource/{self.rid}/rule/{rule_id}")
        except PangolinError as e:
            if e.status != 404:
                raise


# --------------------------------------------------------------------------
# Core logic
# --------------------------------------------------------------------------
class SharingUnavailable(Exception):
    """The list of users sharing the Plex server can't be read (yet)."""


class AccessManager:
    def __init__(self, store: Store, pangolin: "Pangolin | list[Pangolin]", max_ips: int,
                 prio_min: int, prio_max: int, notify=None, allowed_users=None) -> None:
        self.store = store
        # One client per Pangolin resource the IPs are whitelisted on
        self.pgs = list(pangolin) if isinstance(pangolin, (list, tuple)) else [pangolin]
        self.pg = self.pgs[0]
        self.max_ips = max_ips
        self.prio_min = prio_min
        self.prio_max = prio_max
        self.notify = notify
        # async () -> set of Plex user ids that may use the server; None disables revocation
        self.allowed_users = allowed_users
        self.lock = asyncio.Lock()
        self.warnings: list[str] = []
        self.names: dict[int, str] = {}  # resource id -> name, read at each sync

    async def _notify(self, title: str, msg: str, **kw) -> None:
        if self.notify:
            await self.notify(title, msg, **kw)

    def _client(self, rid: int):
        for pg in self.pgs:
            if pg.rid == rid:
                return pg
        return self.pgs[0].for_resource(rid)  # a resource no longer configured

    def _free_priority(self, rules: list[dict]) -> int:
        used = {r["priority"] for r in rules}
        for p in range(self.prio_min, self.prio_max + 1):
            if p not in used:
                return p
        raise PangolinError(f"No free rule priority between {self.prio_min} and {self.prio_max}")

    async def _ensure_rule(self, ip: str) -> None:
        """Make sure an ACCEPT rule exists for this IP on every resource."""
        for pg in self.pgs:
            await self._ensure_rule_on(pg, ip)

    async def _ensure_rule_on(self, pg, ip: str) -> None:
        rules = await pg.list_rules()
        ids = {r["ruleId"] for r in rules}
        own = self.store.rule_for(pg.rid, ip)
        if own is not None and own in ids:
            return
        manual = any(
            r["match"] == "IP" and r["value"] == ip and r["action"] == "ACCEPT"
            and r.get("enabled", True) and r["ruleId"] != own
            for r in rules
        )
        if manual:  # someone already allowed it by hand: don't duplicate, don't own it
            self.store.del_rule(pg.rid, ip)
            return
        rule_id = await pg.create_ip_rule(ip, self._free_priority(rules))
        self.store.set_rule(pg.rid, ip, rule_id)
        log.info("Created Pangolin rule %s for %s on resource %s", rule_id, ip, pg.rid)

    async def _release(self, ip: str) -> None:
        """Delete our rules for this IP if no user needs it anymore."""
        if self.store.ip_in_use(ip):
            return
        for row in self.store.rules_for_ip(ip):
            if row["resource_id"] == 0:
                continue  # not matched to a resource yet: the next sync handles it
            await self._client(row["resource_id"]).delete_rule(row["rule_id"])
            self.store.del_rule(row["resource_id"], ip)
            log.info("Deleted Pangolin rule %s for %s on resource %s", row["rule_id"], ip, row["resource_id"])

    async def register(self, user_id: str, username: str, ip: str,
                       plex_id: int | None = None) -> dict:
        async with self.lock:
            now = int(time.time())
            if self.store.entry(user_id, ip):
                await self._ensure_rule(ip)
                self.store.touch(user_id, username, ip, now, plex_id)
                return {"added": False, "removed": []}

            # Create the new rule first, so a failure leaves the old IPs intact
            await self._ensure_rule(ip)
            self.store.add_entry(user_id, username, ip, now, plex_id)

            removed = []
            entries = [e for e in self.store.user_entries(user_id) if e["ip"] != ip]
            while len(entries) >= self.max_ips:
                old = entries.pop(0)  # least recently used
                self.store.del_entry(user_id, old["ip"])
                await self._release(old["ip"])
                removed.append(old["ip"])

        msg = f"{username} authorized {ip}"
        if removed:
            msg += f" (replaced {', '.join(removed)})"
        log.info(msg)
        await self._notify("PangoGate: IP authorized", msg, tags="key")
        return {"added": True, "removed": removed}

    async def remove(self, user_id: str, ip: str, by: str | None = None) -> bool:
        async with self.lock:
            row = self.store.entry(user_id, ip)
            if not row:
                return False
            self.store.del_entry(user_id, ip)
            await self._release(ip)
        who = by or row["username"]
        msg = f"{who} removed {ip}" + (f" for {row['username']}" if by else "")
        log.info(msg)
        await self._notify("PangoGate: IP removed", msg, tags="wastebasket")
        return True

    async def _revoke_unshared(self) -> tuple[list[tuple[str, list[str]]], list[str]]:
        """Remove the IPs of users who no longer have access to the Plex server.

        Must be called with the lock held. Returns (revoked, warnings).
        """
        if not self.allowed_users:
            return [], []
        try:
            allowed = await self.allowed_users()
        except SharingUnavailable as e:
            return [], [str(e)]
        except Exception as e:  # network error etc.: never revoke on a failed lookup
            return [], [f"Could not read the Plex sharing list, nobody was removed ({e})."]
        revoked, warn, unknown = [], [], 0
        signed_out = self.store.end_sessions_not_in(allowed, int(time.time()))
        for name in signed_out:
            log.info("Signed out %s: no longer has access to the Plex server", name)
        for u in self.store.users():
            if u["plex_id"] is None:
                unknown += 1
                continue
            if u["plex_id"] in allowed:
                continue
            ips = [e["ip"] for e in self.store.user_entries(u["user_id"])]
            for ip in ips:
                self.store.del_entry(u["user_id"], ip)
                await self._release(ip)
            revoked.append((u["username"], ips))
        if unknown:
            warn.append(f"{unknown} user(s) authorized IPs before automatic removal existed: they will be "
                        "checked once they visit the page again (or remove them here).")
        return revoked, warn

    async def reconcile(self) -> None:
        """Bring Pangolin in line with the database and refresh config warnings."""
        async with self.lock:
            revoked, sharing_warn = await self._revoke_unshared()
            rules_by = {pg.rid: await pg.list_rules() for pg in self.pgs}
            configured = set(rules_by)
            deleted_by_admin: dict[str, list[str]] = {}
            sync_warn: list[str] = []

            # Rules saved by a single-resource version: find which resource each belongs to
            for row in self.store.rules_on(0):
                for rid, rules in rules_by.items():
                    if any(r["ruleId"] == row["rule_id"] and r.get("value") == row["ip"] for r in rules):
                        self.store.set_rule(rid, row["ip"], row["rule_id"])
                        break
                self.store.del_rule(0, row["ip"])

            # Resources removed from PANGOLIN_RESOURCE_ID: delete the rules we made there
            for row in self.store.all_rules():
                if row["resource_id"] not in configured:
                    try:
                        await self._client(row["resource_id"]).delete_rule(row["rule_id"])
                        self.store.del_rule(row["resource_id"], row["ip"])
                    except PangolinError as e:
                        sync_warn.append(f"Could not delete rule {row['rule_id']} ({row['ip']}) on resource "
                                         f"{row['resource_id']}, which is no longer configured ({e}).")

            for rid, rules in rules_by.items():
                owned = self.store.rules_on(rid)
                if owned and not rules:
                    # Pangolin answered with no rules at all: more likely a glitch than a real change
                    sync_warn.append(f"Pangolin returned no rules at all for resource {rid}: nothing was "
                                     "removed. If you really deleted every rule, click Re-sync again.")
                    continue
                ids = {r["ruleId"] for r in rules}
                for row in owned:
                    if row["rule_id"] not in ids:
                        # Deleted in Pangolin by an admin: treat it as "remove this IP" everywhere
                        entries = [e for e in self.store.all_entries() if e["ip"] == row["ip"]]
                        users = deleted_by_admin.setdefault(row["ip"], [])
                        for e in entries:
                            self.store.del_entry(e["user_id"], e["ip"])
                            if e["username"] not in users:
                                users.append(e["username"])
                        self.store.del_rule(rid, row["ip"])

            # Rules nobody needs anymore (on every resource), then missing ones
            for row in self.store.all_rules():
                if row["resource_id"] in configured and not self.store.ip_in_use(row["ip"]):
                    await self._client(row["resource_id"]).delete_rule(row["rule_id"])
                    self.store.del_rule(row["resource_id"], row["ip"])
            for ip in self.store.distinct_ips():
                await self._ensure_rule(ip)

            config_warn: list[str] = []
            for pg in self.pgs:
                config_warn += await self._check_config(pg, await pg.list_rules())
            self.warnings = sharing_warn + sync_warn + config_warn
        for ip, users in deleted_by_admin.items():
            msg = f"Rule for {ip} was deleted in Pangolin: removed it for {', '.join(users) or 'nobody'}"
            log.info(msg)
            await self._notify("PangoGate: IP removed in Pangolin", msg, tags="wastebasket")
        for name, ips in revoked:
            msg = f"{name} no longer has access to the Plex server: removed {', '.join(ips) or 'no IPs'}"
            log.info(msg)
            await self._notify("PangoGate: user revoked", msg, tags="no_entry")
        for w in self.warnings:
            log.warning("Config: %s", w)

    async def _check_config(self, pg, rules: list[dict]) -> list[str]:
        warn = []
        pangolin_auth = False  # with Pangolin auth on, non-whitelisted visitors get its login page
        name = f"resource {pg.rid}"
        try:
            res = await pg.get_resource()
            name = res.get("name") or name
            self.names[pg.rid] = name
            pangolin_auth = bool(res.get("sso") or res.get("emailWhitelistEnabled"))
            if not res.get("applyRules"):
                warn.append("Rules are disabled on this Pangolin resource: enable them, otherwise the whitelist has no effect.")
        except PangolinError as e:
            warn.append(f"Could not read the resource settings ({e}).")
        active = [r for r in rules if r.get("enabled", True)]
        catch_all = {"0.0.0.0/0": None, "::/0": None}
        for r in active:
            if r["action"] == "DROP" and r["match"] == "CIDR" and r["value"] in catch_all:
                catch_all[r["value"]] = r["priority"]
        disabled = [r for r in rules if not r.get("enabled", True)]
        for cidr, prio in catch_all.items():
            fam = "IPv4" if cidr == "0.0.0.0/0" else "IPv6"
            if prio is None and pangolin_auth:
                continue  # not blocked, but they hit Pangolin's login page: a valid setup
            if prio is None and any(r["action"] == "DROP" and r["value"] == cidr for r in disabled):
                warn.append(f"The DROP {cidr} rule is disabled: non-whitelisted {fam} visitors are not blocked.")
            elif prio is None:
                warn.append(f"No DROP {cidr} rule: non-whitelisted {fam} visitors are not blocked. "
                            f"Add DROP / CIDR / {cidr} with priority {self.prio_max + 101 + (cidr == '::/0')}.")
            elif prio <= self.prio_max:
                warn.append(f"DROP {cidr} has priority {prio}, which is checked before (or among) the whitelist "
                            f"rules ({self.prio_min}-{self.prio_max}): whitelisted users may be blocked. "
                            f"Move it to {self.prio_max + 101 + (cidr == '::/0')} or higher.")
        own_ids = {row["rule_id"] for row in self.store.rules_on(pg.rid)}
        off = sorted(r["value"] for r in disabled if r["ruleId"] in own_ids)
        if off:
            warn.append(f"{len(off)} whitelist rule(s) are disabled in Pangolin, so these IPs are not "
                        f"allowed: {', '.join(off)}. Enable them in Pangolin or remove them here.")
        for r in active:
            if r["action"] == "ACCEPT" and r["match"] in ("COUNTRY", "ASN", "REGION", "COUNTRY_IS_NOT"):
                warn.append(f"ACCEPT {r['match']} {r['value']} (priority {r['priority']}) still lets anyone "
                            f"matching it in without being whitelisted.")
        if len(self.pgs) > 1:  # say which resource each warning is about
            warn = [f"{name}: {w}" for w in warn]
        return warn


# --------------------------------------------------------------------------
# Plex sign-in (PIN flow)
# --------------------------------------------------------------------------
class PlexAuth:
    API = "https://plex.tv/api/v2"

    def __init__(self, client_id: str, product: str, transport=None) -> None:
        self.client_id = client_id
        self.product = product
        self.http = httpx.AsyncClient(
            transport=transport or _transport(),
            timeout=15,
            headers={
                "Accept": "application/json",
                "X-Plex-Product": product,
                "X-Plex-Version": "1.0",
                "X-Plex-Client-Identifier": client_id,
            },
        )

    async def close(self) -> None:
        await self.http.aclose()

    async def create_pin(self) -> tuple[int, str]:
        r = await self.http.post(f"{self.API}/pins", params={"strong": "true"})
        r.raise_for_status()
        d = r.json()
        return int(d["id"]), d["code"]

    def auth_url(self, code: str, forward_url: str) -> str:
        return "https://app.plex.tv/auth#?" + urlencode({
            "clientID": self.client_id,
            "code": code,
            "forwardUrl": forward_url,
            "context[device][product]": self.product,
        })

    async def pin_code(self, pin_id: int) -> str | None:
        """Code of a PIN created for our client id and not used yet, else None."""
        r = await self.http.get(f"{self.API}/pins/{pin_id}")
        if r.status_code in (400, 404):
            return None
        r.raise_for_status()
        d = r.json()
        return None if d.get("authToken") else d.get("code")

    async def pin_token(self, pin_id: int) -> str | None:
        r = await self.http.get(f"{self.API}/pins/{pin_id}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json().get("authToken")

    async def user(self, token: str) -> dict:
        r = await self.http.get(f"{self.API}/user", headers={"X-Plex-Token": token})
        r.raise_for_status()
        return r.json()

    async def server_access(self, token: str, server_id: str) -> tuple[bool, bool]:
        """Return (has_access, is_owner) for our server."""
        r = await self.http.get(f"{self.API}/resources", params={"includeHttps": "1"},
                                headers={"X-Plex-Token": token})
        r.raise_for_status()
        for res in r.json():
            if res.get("clientIdentifier") == server_id and "server" in (res.get("provides") or ""):
                return True, res.get("owned") is True
        return False, False

    async def shared_user_ids(self, owner_token: str, server_id: str) -> set[int]:
        """Plex user ids the server is shared with (friends + Plex Home members).

        Uses the owner's token. The owner's own id is not included.
        """
        r = await self.http.get("https://plex.tv/api/users",
                                headers={"X-Plex-Token": owner_token, "Accept": "application/xml"})
        if r.status_code == 401:
            raise SharingUnavailable("PLEX_TOKEN is not (or no longer) a valid Plex token: nobody was removed. "
                                     "Update it with the server owner's current token.")
        r.raise_for_status()
        root = ET.fromstring(r.text)
        if root.tag != "MediaContainer":
            raise ValueError(f"unexpected answer from plex.tv/api/users: <{root.tag}>")
        ids = set()
        for u in root.iter("User"):
            servers = {s.get("machineIdentifier") for s in u.iter("Server")}
            if u.get("home") == "1" or server_id in servers:
                ids.add(int(u.get("id")))
        return ids


async def fetch_server_id(plex_url: str) -> str:
    async with httpx.AsyncClient(transport=_transport(), timeout=10) as c:
        r = await c.get(f"{plex_url}/identity")
        r.raise_for_status()
    mid = ET.fromstring(r.text).attrib.get("machineIdentifier")
    if not mid:
        raise RuntimeError(f"No machineIdentifier in {plex_url}/identity")
    return mid


# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------
async def ntfy(title: str, msg: str, priority: str = "default", tags: str = "") -> None:
    if not settings.ntfy_topic:
        return
    headers = {"Title": title, "Priority": priority, "Tags": tags}
    if settings.ntfy_token:
        headers["Authorization"] = f"Bearer {settings.ntfy_token}"
    try:
        async with httpx.AsyncClient(transport=_transport(), timeout=10) as c:
            r = await c.post(f"{settings.ntfy_url}/{settings.ntfy_topic}",
                             content=msg.encode(), headers=headers)
            r.raise_for_status()
    except Exception as e:  # never let a notification break a request
        log.warning("ntfy failed: %s", e)


# --------------------------------------------------------------------------
# Web app
# --------------------------------------------------------------------------
PLACEHOLDER_SECRETS = {"change_me", "changeme", "change-me", "secret", "password", "session_secret"}


def check_session_secret(value: str) -> str | None:
    """Error message if SESSION_SECRET can't be used safely, else None."""
    if value.strip().lower() in PLACEHOLDER_SECRETS:
        return "SESSION_SECRET is still a placeholder. Generate one with: openssl rand -hex 32"
    if len(value) < 32:
        return "SESSION_SECRET is too short (32 characters minimum). Generate one with: openssl rand -hex 32"
    return None


def _session_secret() -> str:
    if s := _env("SESSION_SECRET"):
        if err := check_session_secret(s):
            raise RuntimeError(err)  # a guessable secret would let anyone forge an admin session
        return s
    log.warning("SESSION_SECRET is not set: using a random one, users will be signed out at every restart. "
                "Generate one with: openssl rand -hex 32")
    return secrets.token_hex(32)


S: dict = {}  # runtime objects: store, mgr, plex, server_id


async def _periodic_reconcile() -> None:
    while True:
        await asyncio.sleep(settings.reconcile_minutes * 60)
        await _safe_reconcile()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if miss := settings.missing():
        raise RuntimeError(f"Missing settings: {', '.join(miss)}")
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        pass  # reported just below
    if not os.access(settings.data_dir, os.W_OK | os.X_OK):
        uid, gid = os.getuid(), os.getgid()
        raise RuntimeError(
            f"{settings.data_dir} is not writable by the user the app runs as ({uid}:{gid}). "
            f"On the host, run: chown -R {uid}:{gid} <your data folder>  "
            f"(or change 'user:' in docker-compose.yml)")
    db = settings.data_dir / "pangogate.db"
    legacy = settings.data_dir / "plex-access.db"  # name used before the app was renamed
    if legacy.exists() and not db.exists():
        legacy.rename(db)
        log.info("Renamed %s to %s", legacy.name, db.name)
    store = Store(db)
    client_id = store.kv_get("plex_client_id")
    if not client_id:
        client_id = str(uuid.uuid4())
        store.kv_set("plex_client_id", client_id)
    server_id = settings.plex_server_id or await fetch_server_id(settings.plex_url)
    log.info("Plex server id: %s", server_id)

    pg = Pangolin(settings.pangolin_url, settings.pangolin_key, settings.resource_ids[0])
    pgs = [pg] + [pg.for_resource(rid) for rid in settings.resource_ids[1:]]
    plex = PlexAuth(client_id, settings.app_name)

    async def allowed_users() -> set[int]:
        token = settings.plex_owner_token
        if not token:
            raise SharingUnavailable("Automatic removal of users you stop sharing Plex with is off: set PLEX_TOKEN "
                                     "to the Plex server owner's token (or REVOKE_UNSHARED=false to hide this).")
        owner_id = store.kv_get("owner_id")
        if not owner_id:
            owner_id = str((await plex.user(token))["id"])
            store.kv_set("owner_id", owner_id)
        return await plex.shared_user_ids(token, server_id) | {int(owner_id)}

    mgr = AccessManager(store, pgs, settings.max_ips, settings.prio_min, settings.prio_max, notify=ntfy,
                        allowed_users=allowed_users if settings.revoke_unshared else None)
    S.update(store=store, mgr=mgr, plex=plex, server_id=server_id)
    await _safe_reconcile()
    task = asyncio.create_task(_periodic_reconcile())
    yield
    task.cancel()
    await pg.close()
    await plex.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=_session_secret(),
    session_cookie="pangogate",
    max_age=SESSION_TTL,
    same_site="lax",
    https_only=settings.public_url.startswith("https://"),
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    # Pages carry form tokens and IP addresses: never store them in a cache
    if "cache-control" not in resp.headers:
        resp.headers["Cache-Control"] = "no-store"
    if settings.public_url.startswith("https://"):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # Only our own script file may run, and it may only talk to us and plex.tv
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; connect-src 'self' https://plex.tv; "
        "style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    return resp


STATIC = Path(__file__).parent / "static"


@app.get("/static/login.js")
async def login_js():
    return FileResponse(STATIC / "login.js", media_type="text/javascript",
                        headers={"Cache-Control": "no-cache"})


templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.filters["dt"] = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


def _trusted(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:  # ::ffff:192.168.1.10 is 192.168.1.10
        ip = ip.ipv4_mapped
    return any(ip in n for n in settings.trusted_proxies)


class RateLimiter:
    """Sliding window: at most `limit` hits per key per `window` seconds (0 = off)."""

    def __init__(self, limit: int, window: float = 60.0) -> None:
        self.limit = limit
        self.window = window
        self.hits: dict[str, deque] = {}
        self._last_cleanup = time.monotonic()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        q = self.hits.setdefault(key, deque())
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        if now - self._last_cleanup > self.window:  # forget idle keys
            self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] <= self.window}
            self._last_cleanup = now
        return True


LIMITER = RateLimiter(settings.rate_limit)


def rate_limit(request: Request, bucket: str, key: str | None = None) -> None:
    """Per visitor IP (default) or per given key, e.g. a user id."""
    if key is None:
        key = get_client_ip(request)[0] or (request.client.host if request.client else "?")
    if not LIMITER.allow(f"{bucket}:{key}"):
        raise HTTPException(429, "Too many requests, please wait a minute and try again.")


def get_client_ip(request: Request) -> tuple[str | None, str | None]:
    """Return (ip, error). Forwarded headers are used only when the request comes
    from one of TRUSTED_PROXIES. In order:
      1. REAL_IP_HEADER (e.g. CF-Connecting-IP), if configured;
      2. X-Forwarded-For read right to left, skipping trusted proxies: the first
         untrusted address is the visitor (works through several proxies, and an
         X-Forwarded-For sent by the visitor can't override what proxies appended);
      3. X-Real-IP.
    """
    peer = request.client.host if request.client else ""
    cand = peer
    if _trusted(peer):
        found = None
        if settings.real_ip_header:
            found = request.headers.get(settings.real_ip_header, "").split(",")[0].strip() or None
        if not found:
            hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
            for hop in reversed(hops):
                if not _trusted(hop):
                    found = hop
                    break
        if not found:
            found = request.headers.get("x-real-ip", "").strip() or None
        if found:
            cand = found
    try:
        ip = ipaddress.ip_address(cand)
    except ValueError:
        return None, "Could not determine your IP address."
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast:  # Python counts multicast as "global"
        return str(ip), ("This is a private or local address, not a public internet IP. "
                         f"Open this page through {settings.public_url} from the network you want to authorize.")
    if ip.version == 6 and not settings.allow_ipv6:
        return str(ip), ("You are connected over IPv6, but Plex is reached over IPv4 here, so this "
                         "address can't be authorized. Open this page from a connection that uses IPv4 "
                         "(for example another network, or with IPv6 turned off on your device).")
    return str(ip), None


def flash(request: Request, kind: str, text: str) -> None:
    request.session["flash"] = [kind, text]


def current_user(request: Request) -> dict | None:
    """The signed-in user, looked up server-side from the session id in the cookie."""
    if hasattr(request.state, "user"):  # already looked up for this request
        return request.state.user
    request.session.pop("user", None)  # cookie content from versions before 1.3.0
    user = None
    if sid := request.session.get("sid"):
        user = S["store"].session_user(sid, int(time.time()))
        if not user:  # ended (logout elsewhere, revoked) or expired
            request.session.clear()
    request.state.user = user
    return user


def render(request: Request, name: str, **ctx):
    user = current_user(request)
    ctx.update(app_name=settings.app_name, app_version=APP_VERSION, repo_url=REPO_URL, user=user, flash=request.session.pop("flash", None),
               csrf=request.session.get("csrf", ""))
    return templates.TemplateResponse(request, name, ctx)


def csrf_ok(request: Request, token: str | None) -> bool:
    """The form token must match the session's, and both must exist: an empty token
    must never match a session that has none."""
    expected = request.session.get("csrf")
    return bool(expected) and bool(token) and secrets.compare_digest(token, expected)


def is_admin(info: dict, owner: bool) -> bool:
    # Match ADMIN_USERS on the unique username, never on the display title
    return owner or (info.get("username") or "").lower() in settings.admins


def require_user(request: Request, csrf: str | None = None, admin: bool = False) -> dict:
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Please sign in again.")
    if csrf is not None and not csrf_ok(request, csrf):
        raise HTTPException(403, "Invalid form token, reload the page and try again.")
    if admin and not user.get("admin"):
        raise HTTPException(403, "Admins only.")
    return user


def back(path: str = "/") -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


@app.get("/healthz", response_class=PlainTextResponse)
async def healthz() -> str:
    return "ok"


@app.get("/")
async def index(request: Request):
    ip, ip_error = get_client_ip(request)
    user = current_user(request)
    if not user:
        # Anti-forgery token for the browser sign-in step (/login/pin)
        request.session.setdefault("csrf", secrets.token_urlsafe(24))
        return render(request, "index.html", ip=ip, ip_error=ip_error,
                      plex_client_id=S["plex"].client_id)
    store: Store = S["store"]
    current = bool(ip and store.entry(user["id"], ip))
    if current:
        store.touch(user["id"], user["name"], ip, int(time.time()), user.get("plex_id"))
    entries = list(reversed(store.user_entries(user["id"])))  # most recent first
    oldest = entries[-1]["ip"] if len(entries) >= settings.max_ips else None
    return render(request, "index.html", ip=ip, ip_error=ip_error, entries=entries,
                  current=current, max_ips=settings.max_ips, replaces=oldest)


@app.get("/login")
async def login(request: Request):
    rate_limit(request, "signin")
    try:
        pin_id, code = await S["plex"].create_pin()
    except httpx.HTTPError as e:
        log.error("Plex PIN creation failed: %s", e)
        flash(request, "error", "Plex sign-in is unavailable right now, please try again later.")
        return back()
    request.session["pin_id"] = pin_id
    return RedirectResponse(S["plex"].auth_url(code, f"{settings.public_url}/callback"), status_code=303)


@app.post("/login/pin")
async def login_pin(request: Request, pin_id: int = Form(...), csrf: str = Form("")):
    """Second step of the browser sign-in: the browser created the PIN on plex.tv
    (so plex.tv sees the user's IP, not ours) and hands us its id."""
    if not csrf_ok(request, csrf):
        raise HTTPException(403, "Invalid form token, reload the page and try again.")
    rate_limit(request, "signin")
    plex: PlexAuth = S["plex"]
    try:
        code = await plex.pin_code(pin_id)  # also proves the PIN was made for our client id
    except httpx.HTTPError as e:
        log.error("Plex PIN check failed: %s", e)
        raise HTTPException(502, "Plex sign-in is unavailable right now.")
    if not code:
        raise HTTPException(400, "Unknown or already used Plex sign-in code.")
    request.session["pin_id"] = pin_id
    return JSONResponse({"auth_url": plex.auth_url(code, f"{settings.public_url}/callback")})


@app.get("/callback")
async def callback(request: Request):
    pin_id = request.session.pop("pin_id", None)
    if not pin_id:
        return back()
    rate_limit(request, "signin")
    plex: PlexAuth = S["plex"]
    try:
        token = None
        for _ in range(3):  # the token can lag a moment behind the redirect
            token = await plex.pin_token(pin_id)
            if token:
                break
            await asyncio.sleep(1)
        if not token:
            flash(request, "error", "Plex sign-in was not completed. Please try again.")
            return back()
        info = await plex.user(token)
        has_access, owner = await plex.server_access(token, S["server_id"])
    except httpx.HTTPError as e:
        log.error("Plex sign-in failed: %s", e)
        flash(request, "error", "Could not verify your Plex account, please try again later.")
        return back()

    name = info.get("username") or info.get("title") or "Plex user"
    if not has_access:
        log.warning("Denied %s: no access to this Plex server", name)
        flash(request, "error", f"The Plex account “{name}” doesn't have access to this server.")
        return back()

    user = {
        "id": str(info.get("uuid") or info.get("id")),
        "plex_id": int(info["id"]) if info.get("id") is not None else None,
        "name": name,
        "admin": is_admin(info, owner),
    }
    if old := request.session.get("sid"):
        S["store"].end_session(old)
    request.session.clear()  # new session id and form token: nothing carries over
    request.session["sid"] = S["store"].new_session(user, int(time.time()))
    request.session["csrf"] = secrets.token_urlsafe(24)
    log.info("Signed in: %s%s", name, " (admin)" if user["admin"] else "")

    if owner and info.get("id") is not None:
        S["store"].kv_set("owner_id", str(info["id"]))  # not a secret: the owner is never revoked
    return back()


async def _safe_reconcile() -> None:
    try:
        await S["mgr"].reconcile()
    except Exception as e:
        log.error("Reconcile failed: %s", e)


@app.post("/logout")
async def logout(request: Request, csrf: str = Form("")):
    if current_user(request) and not csrf_ok(request, csrf):
        raise HTTPException(403, "Invalid form token, reload the page and try again.")
    if sid := request.session.get("sid"):
        S["store"].end_session(sid)  # the session ends on the server, not just in this browser
    request.session.clear()
    return back()


@app.post("/register")
async def register(request: Request, csrf: str = Form("")):
    user = require_user(request, csrf)
    rate_limit(request, "action", user["id"])
    ip, err = get_client_ip(request)
    if err or not ip:
        flash(request, "error", err or "Could not determine your IP address.")
        return back()
    try:
        res = await S["mgr"].register(user["id"], user["name"], ip, user.get("plex_id"))
    except PangolinError as e:
        log.error("Register %s for %s failed: %s", ip, user["name"], e)
        await ntfy("PangoGate: ERROR", f"Could not authorize {ip} for {user['name']}: {e}",
                   priority="high", tags="rotating_light")
        flash(request, "error", "Could not update access right now. The admin has been notified.")
        return back()
    if not res["added"]:
        flash(request, "ok", f"{ip} is already authorized.")
    elif res["removed"]:
        flash(request, "ok", f"{ip} is now authorized. Your oldest IP ({', '.join(res['removed'])}) was removed.")
    else:
        flash(request, "ok", f"{ip} is now authorized. Plex should work from this network within a minute.")
    return back()


@app.post("/remove")
async def remove(request: Request, ip: str = Form(...), csrf: str = Form("")):
    user = require_user(request, csrf)
    rate_limit(request, "action", user["id"])
    try:
        ok = await S["mgr"].remove(user["id"], ip)
    except PangolinError as e:
        log.error("Remove %s for %s failed: %s", ip, user["name"], e)
        flash(request, "error", "Could not update access right now, please try again later.")
        return back()
    flash(request, "ok" if ok else "error", f"{ip} removed." if ok else "IP not found.")
    return back()


@app.get("/admin")
async def admin(request: Request):
    require_user(request, admin=True)
    mgr = S["mgr"]
    resources = [f"{mgr.names.get(pg.rid, 'resource')} ({pg.rid})" for pg in mgr.pgs]
    return render(request, "admin.html", entries=S["store"].all_entries(), resources=resources,
                  warnings=S["mgr"].warnings, max_ips=settings.max_ips,
                  prio=(settings.prio_min, settings.prio_max))


@app.post("/admin/remove")
async def admin_remove(request: Request, user_id: str = Form(...), ip: str = Form(...),
                       csrf: str = Form("")):
    user = require_user(request, csrf, admin=True)
    rate_limit(request, "action", user["id"])
    try:
        ok = await S["mgr"].remove(user_id, ip, by=user["name"])
    except PangolinError as e:
        flash(request, "error", f"Pangolin error: {e}")
        return back("/admin")
    flash(request, "ok" if ok else "error", f"{ip} removed." if ok else "Entry not found.")
    return back("/admin")


@app.post("/admin/reconcile")
async def admin_reconcile(request: Request, csrf: str = Form("")):
    user = require_user(request, csrf, admin=True)
    rate_limit(request, "action", user["id"])
    try:
        await S["mgr"].reconcile()
        flash(request, "ok", "Pangolin rules re-synced and configuration re-checked.")
    except PangolinError as e:
        flash(request, "error", f"Pangolin error: {e}")
    return back("/admin")
