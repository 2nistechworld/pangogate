"""Offline tests: a fake Pangolin API and fake plex.tv answers, no network."""
import asyncio
import ipaddress
import tempfile
from pathlib import Path

import httpx
import pytest
from starlette.requests import Request

from app import main
from app.main import AccessManager, PangolinError, PlexAuth, SharingUnavailable, Store

SERVER = "0123456789abcdef0123456789abcdef01234567"


class FakePangolin:
    def __init__(self, rules=None, apply_rules=True, rid=2, name="Plex"):
        self.rid, self.name = rid, name
        self.rules = list(rules or [])
        self.apply_rules = apply_rules
        self.next_id = 1000
        self.fail_create = False

    async def get_resource(self):
        return {"applyRules": self.apply_rules, "name": self.name}

    async def list_rules(self):
        return [dict(r) for r in self.rules]

    async def create_ip_rule(self, ip, priority):
        if self.fail_create:
            raise PangolinError("boom", 500)
        self.next_id += 1
        self.rules.append({"ruleId": self.next_id, "action": "ACCEPT", "match": "IP",
                           "value": ip, "priority": priority, "enabled": True})
        return self.next_id

    async def delete_rule(self, rule_id):
        self.rules = [r for r in self.rules if r["ruleId"] != rule_id]

    def ip_rules(self):
        return {r["value"]: r for r in self.rules if r["match"] == "IP"}


GOOD_RULES = [
    {"ruleId": 1, "action": "DROP", "match": "CIDR", "value": "0.0.0.0/0", "priority": 1000, "enabled": True},
    {"ruleId": 2, "action": "DROP", "match": "CIDR", "value": "::/0", "priority": 1001, "enabled": True},
]


def make(rules=GOOD_RULES, max_ips=3, allowed=None):
    pg = FakePangolin(rules)
    store = Store(Path(tempfile.mkdtemp()) / "t.db")
    sent = []

    async def notify(title, msg, **kw):
        sent.append(msg)

    mgr = AccessManager(store, pg, max_ips, 100, 899, notify=notify, allowed_users=allowed)
    return mgr, pg, store, sent


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------- whitelist

def test_register_creates_unique_rules_in_range():
    mgr, pg, store, sent = make()
    for i in (1, 2, 3):
        run(mgr.register("u1", "alice", f"203.0.113.{i}", plex_id=11))
    rules = pg.ip_rules()
    assert set(rules) == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}
    prios = [r["priority"] for r in rules.values()]
    assert len(set(prios)) == 3 and all(100 <= p <= 899 for p in prios)
    assert len(sent) == 3


def test_register_same_ip_is_noop():
    mgr, pg, store, _ = make()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    assert run(mgr.register("u1", "alice", "203.0.113.1")) == {"added": False, "removed": []}
    assert len(pg.ip_rules()) == 1


def test_limit_replaces_least_recently_used():
    mgr, pg, store, _ = make(max_ips=2)
    run(mgr.register("u1", "alice", "203.0.113.1"))
    store.touch("u1", "alice", "203.0.113.1", 1)           # make .1 the oldest
    run(mgr.register("u1", "alice", "203.0.113.2"))
    res = run(mgr.register("u1", "alice", "203.0.113.3"))
    assert res["removed"] == ["203.0.113.1"]
    assert set(pg.ip_rules()) == {"203.0.113.2", "203.0.113.3"}


def test_shared_ip_keeps_rule_until_last_user_leaves():
    mgr, pg, store, _ = make()
    run(mgr.register("u1", "alice", "203.0.113.9"))
    run(mgr.register("u2", "bob", "203.0.113.9"))
    assert len(pg.ip_rules()) == 1
    run(mgr.remove("u1", "203.0.113.9"))
    assert "203.0.113.9" in pg.ip_rules()
    run(mgr.remove("u2", "203.0.113.9"))
    assert pg.ip_rules() == {}


def test_remove_other_users_ip_is_refused():
    mgr, pg, store, _ = make()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    assert run(mgr.remove("u2", "203.0.113.1")) is False
    assert "203.0.113.1" in pg.ip_rules()


def test_failed_create_keeps_existing_ips():
    mgr, pg, store, _ = make(max_ips=1)
    run(mgr.register("u1", "alice", "203.0.113.1"))
    pg.fail_create = True
    with pytest.raises(PangolinError):
        run(mgr.register("u1", "alice", "203.0.113.2"))
    assert [e["ip"] for e in store.user_entries("u1")] == ["203.0.113.1"]
    assert set(pg.ip_rules()) == {"203.0.113.1"}


def test_manual_rule_is_not_duplicated_or_deleted():
    manual = {"ruleId": 5, "action": "ACCEPT", "match": "IP", "value": "203.0.113.7", "priority": 10, "enabled": True}
    mgr, pg, store, _ = make(rules=GOOD_RULES + [manual])
    run(mgr.register("u1", "alice", "203.0.113.7"))
    assert [r["ruleId"] for r in pg.rules if r["value"] == "203.0.113.7"] == [5]
    run(mgr.remove("u1", "203.0.113.7"))
    assert any(r["ruleId"] == 5 for r in pg.rules)


def test_rule_deleted_in_pangolin_removes_the_ip():
    mgr, pg, store, sent = make()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    run(mgr.register("u2", "bob", "203.0.113.1"))
    run(mgr.register("u1", "alice", "203.0.113.2"))
    run(pg.delete_rule(pg.ip_rules()["203.0.113.1"]["ruleId"]))  # admin deletes it in Pangolin
    run(mgr.reconcile())
    assert set(pg.ip_rules()) == {"203.0.113.2"}                  # not recreated
    assert [e["ip"] for e in store.all_entries()] == ["203.0.113.2"]
    assert any("deleted in Pangolin" in m and "alice" in m and "bob" in m for m in sent)


def test_empty_rule_list_is_treated_as_a_glitch():
    mgr, pg, store, _ = make()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    real = pg.rules
    pg.rules = []                     # Pangolin suddenly answers "no rules at all"
    run(mgr.reconcile())
    assert len(store.user_entries("u1")) == 1
    assert any("no rules at all" in w for w in mgr.warnings)
    pg.rules = real


def test_reconcile_removes_orphan_rules():
    mgr, pg, store, _ = make()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    store.set_rule(pg.rid, "198.51.100.1", run(pg.create_ip_rule("198.51.100.1", 150)))  # orphan
    run(mgr.reconcile())
    assert set(pg.ip_rules()) == {"203.0.113.1"}


# ---------------------------------------------------------------- warnings

def test_config_warnings():
    bad = [
        {"ruleId": 1, "action": "ACCEPT", "match": "COUNTRY", "value": "FR", "priority": 1, "enabled": True},
        {"ruleId": 2, "action": "DROP", "match": "CIDR", "value": "0.0.0.0/0", "priority": 4, "enabled": True},
    ]
    mgr, *_ = make(rules=bad)
    run(mgr.reconcile())
    text = " | ".join(mgr.warnings)
    assert "DROP 0.0.0.0/0 has priority 4" in text
    assert "No DROP ::/0" in text
    assert "ACCEPT COUNTRY FR" in text


def test_disabled_rules_are_reported():
    off_drop = [dict(GOOD_RULES[0], enabled=False), GOOD_RULES[1]]
    mgr, pg, store, _ = make(rules=off_drop)
    run(mgr.register("u1", "alice", "203.0.113.1"))
    pg.rules[-1]["enabled"] = False
    run(mgr.reconcile())
    text = " | ".join(mgr.warnings)
    assert "DROP 0.0.0.0/0 rule is disabled" in text
    assert "disabled in Pangolin" in text and "203.0.113.1" in text
    assert len(pg.ip_rules()) == 1  # a disabled own rule is not duplicated


def test_no_drop_needed_when_pangolin_auth_is_on():
    mgr, pg, *_ = make(rules=[])
    pg.get_resource = lambda: asyncio.sleep(0, {"applyRules": True, "sso": True})
    run(mgr.reconcile())
    assert mgr.warnings == []


def test_no_warnings_with_good_rules():
    mgr, *_ = make()
    run(mgr.reconcile())
    assert mgr.warnings == []


# ---------------------------------------------------------------- revocation

def test_unshared_user_is_revoked():
    allowed = {11}

    async def allowed_users():
        return set(allowed)

    mgr, pg, store, sent = make(allowed=allowed_users)
    run(mgr.register("u1", "alice", "203.0.113.1", plex_id=11))
    run(mgr.register("u2", "bob", "203.0.113.2", plex_id=22))
    run(mgr.register("u2", "bob", "203.0.113.1", plex_id=22))  # shares alice's IP
    run(mgr.reconcile())
    assert store.user_entries("u2") == []
    assert set(pg.ip_rules()) == {"203.0.113.1"}  # still needed by alice
    assert any("bob no longer has access" in m for m in sent)


def test_unshared_user_is_signed_out():
    async def allowed_users():
        return {11}

    mgr, pg, store, _ = make(allowed=allowed_users)
    now = int(main.time.time())
    alice = store.new_session({"id": "u1", "plex_id": 11, "name": "alice", "admin": False}, now)
    bob = store.new_session({"id": "u2", "plex_id": 22, "name": "bob", "admin": False}, now)  # no IPs
    run(mgr.reconcile())
    assert store.session_user(alice, now)["name"] == "alice"
    assert store.session_user(bob, now) is None


# ---------------------------------------------------------------- sessions

def test_session_store():
    store = Store(Path(tempfile.mkdtemp()) / "t.db")
    sid = store.new_session({"id": "u1", "plex_id": 11, "name": "alice", "admin": True}, 1000)
    assert store.session_user(sid, 1001) == {"id": "u1", "plex_id": 11, "name": "alice", "admin": True}
    assert store.session_user("forged", 1001) is None
    # Only a hash of the id is stored: a copy of the database can't be used to sign in
    assert sid not in str([tuple(r) for r in store.db.execute("SELECT * FROM sessions")])
    # Activity extends the session; inactivity ends it
    assert store.session_user(sid, 1000 + main.SESSION_TTL - 1)
    assert store.session_user(sid, 1000 + 2 * main.SESSION_TTL - 2)
    assert store.session_user(sid, 1000 + 4 * main.SESSION_TTL) is None
    sid2 = store.new_session({"id": "u1", "plex_id": 11, "name": "alice", "admin": False}, 1000)
    store.end_session(sid2)
    assert store.session_user(sid2, 1001) is None


def test_lookup_failure_never_revokes():
    async def allowed_users():
        raise httpx.ConnectError("plex.tv down")

    mgr, pg, store, _ = make(allowed=allowed_users)
    run(mgr.register("u2", "bob", "203.0.113.2", plex_id=22))
    run(mgr.reconcile())
    assert len(store.user_entries("u2")) == 1
    assert any("nobody was removed" in w for w in mgr.warnings)


def test_missing_owner_token_is_a_warning():
    async def allowed_users():
        raise SharingUnavailable("sign in as owner")

    mgr, *_ = make(allowed=allowed_users)
    run(mgr.reconcile())
    assert mgr.warnings == ["sign in as owner"]


def test_entries_without_plex_id_are_kept():
    async def allowed_users():
        return set()

    mgr, pg, store, _ = make(allowed=allowed_users)
    run(mgr.register("u1", "alice", "203.0.113.1"))  # created before plex_id existed
    run(mgr.reconcile())
    assert len(store.user_entries("u1")) == 1
    assert any("before automatic removal" in w for w in mgr.warnings)


USERS_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<MediaContainer friendlyName="myPlex" identifier="com.plexapp.plugins.myplex" size="4">
  <User id="11" title="alice" username="alice" home="0"><Server machineIdentifier="{SERVER}" name="Home"/></User>
  <User id="22" title="bob" username="bob" home="0"><Server machineIdentifier="other-server" name="Other"/></User>
  <User id="33" title="kid" username="" home="1"></User>
  <User id="44" title="carol" username="carol" home="0"></User>
</MediaContainer>"""


def test_shared_user_ids_parsing():
    def handler(request):
        assert request.headers["X-Plex-Token"] == "owner-token"
        return httpx.Response(200, text=USERS_XML)

    plex = PlexAuth("cid", "Test", transport=httpx.MockTransport(handler))
    assert run(plex.shared_user_ids("owner-token", SERVER)) == {11, 33}


def test_shared_user_ids_invalid_token():
    plex = PlexAuth("cid", "Test", transport=httpx.MockTransport(lambda r: httpx.Response(401)))
    with pytest.raises(SharingUnavailable):
        run(plex.shared_user_ids("bad", SERVER))


def test_server_access():
    resources = [{"clientIdentifier": SERVER, "provides": "server", "owned": False},
                 {"clientIdentifier": "x", "provides": "client,player"}]
    plex = PlexAuth("cid", "Test", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=resources)))
    assert run(plex.server_access("t", SERVER)) == (True, False)
    assert run(plex.server_access("t", "unknown")) == (False, False)


# ---------------------------------------------------------------- client IP

def req(peer, headers=None):
    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "client": (peer, 1234), "headers": hdrs})


@pytest.fixture
def trust_newt(monkeypatch):
    monkeypatch.setattr(main.settings, "trusted_proxies", [ipaddress.ip_network("192.168.1.10/32")])


def test_ip_from_trusted_proxy(trust_newt):
    assert main.get_client_ip(req("192.168.1.10", {"X-Real-IP": "82.1.2.3"})) == ("82.1.2.3", None)
    assert main.get_client_ip(req("192.168.1.10", {"X-Forwarded-For": "1.1.1.1, 82.1.2.4"}))[0] == "82.1.2.4"


def test_ip_header_ignored_from_untrusted_peer(trust_newt):
    ip, err = main.get_client_ip(req("192.168.1.50", {"X-Real-IP": "1.2.3.4"}))
    assert ip == "192.168.1.50" and err  # private address -> refused


def test_private_and_cgnat_addresses_are_refused(trust_newt):
    for bad in ("10.0.0.5", "100.64.1.1", "127.0.0.1", "fd00::1"):
        assert main.get_client_ip(req("192.168.1.10", {"X-Real-IP": bad}))[1]


def test_pangolin_chain(trust_newt):
    # Pangolin's Traefik (VPS) sets both headers to the visitor; Newt forwards as is
    hdr = {"X-Forwarded-For": "82.1.2.3", "X-Real-IP": "82.1.2.3"}
    assert main.get_client_ip(req("192.168.1.10", hdr)) == ("82.1.2.3", None)


# Cloudflare edge -> cloudflared (172.20.0.3) -> Traefik (172.20.0.2) -> app
DOCKER_NET = [ipaddress.ip_network("172.20.0.0/16")]


@pytest.fixture
def cloudflare(monkeypatch):
    monkeypatch.setattr(main.settings, "trusted_proxies", DOCKER_NET)
    monkeypatch.setattr(main.settings, "real_ip_header", "")


def test_cloudflare_with_real_ip_header(cloudflare, monkeypatch):
    monkeypatch.setattr(main.settings, "real_ip_header", "CF-Connecting-IP")
    # Traefik doesn't trust cloudflared: it replaced XFF / X-Real-IP with cloudflared's IP
    hdr = {"CF-Connecting-IP": "82.1.2.3", "X-Forwarded-For": "172.20.0.3", "X-Real-IP": "172.20.0.3"}
    assert main.get_client_ip(req("172.20.0.2", hdr)) == ("82.1.2.3", None)


def test_cloudflare_xff_when_traefik_trusts_cloudflared(cloudflare):
    # Visitor forged an XFF; Cloudflare appended the real IP, Traefik appended cloudflared,
    # and Traefik created X-Real-IP with cloudflared's address
    hdr = {"X-Forwarded-For": "6.6.6.6, 82.1.2.3, 172.20.0.3", "X-Real-IP": "172.20.0.3"}
    assert main.get_client_ip(req("172.20.0.2", hdr)) == ("82.1.2.3", None)


def test_cloudflare_without_config_is_refused_not_guessed(cloudflare):
    # Traefik replaced everything with cloudflared's IP: nothing public -> refused
    hdr = {"CF-Connecting-IP": "82.1.2.3", "X-Forwarded-For": "172.20.0.3", "X-Real-IP": "172.20.0.3"}
    ip, err = main.get_client_ip(req("172.20.0.2", hdr))
    assert ip == "172.20.0.3" and err


def test_ipv6_allowed_by_default(cloudflare):
    hdr = {"X-Forwarded-For": "2a01:4f8::1"}
    assert main.get_client_ip(req("172.20.0.2", hdr)) == ("2a01:4f8::1", None)


def test_ipv6_refused_when_disabled(cloudflare, monkeypatch):
    monkeypatch.setattr(main.settings, "allow_ipv6", False)
    ip, err = main.get_client_ip(req("172.20.0.2", {"X-Forwarded-For": "2a01:4f8::1"}))
    assert ip == "2a01:4f8::1" and "IPv6" in err
    assert main.get_client_ip(req("172.20.0.2", {"X-Forwarded-For": "82.1.2.3"})) == ("82.1.2.3", None)


def test_multicast_is_refused(cloudflare):
    for bad in ("224.0.0.1", "239.1.2.3", "ff02::1"):
        assert main.get_client_ip(req("172.20.0.2", {"X-Forwarded-For": bad}))[1]


def test_ipv4_mapped_proxy_address_is_trusted(cloudflare):
    # A dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d
    assert main.get_client_ip(req("::ffff:172.20.0.2", {"X-Forwarded-For": "82.1.2.3"})) == ("82.1.2.3", None)


def test_session_secret_validation():
    assert main.check_session_secret("CHANGE_ME")
    assert main.check_session_secret("changeme")
    assert main.check_session_secret("short-secret")
    assert main.check_session_secret("0" * 64) is None


def test_real_ip_header_ignored_from_untrusted_peer(cloudflare, monkeypatch):
    monkeypatch.setattr(main.settings, "real_ip_header", "CF-Connecting-IP")
    ip, err = main.get_client_ip(req("192.168.5.5", {"CF-Connecting-IP": "1.2.3.4"}))
    assert ip == "192.168.5.5" and err


# ---------------------------------------------------------------- several resources

def make_multi(allowed=None):
    plex = FakePangolin(GOOD_RULES, rid=2, name="Plex")
    seer = FakePangolin([], rid=6, name="Seer")
    seer.next_id = 5000                               # rule ids are global in Pangolin
    store = Store(Path(tempfile.mkdtemp()) / "t.db")
    sent = []

    async def notify(title, msg, **kw):
        sent.append(msg)

    mgr = AccessManager(store, [plex, seer], 3, 100, 899, notify=notify, allowed_users=allowed)
    return mgr, plex, seer, store, sent


def test_ip_is_whitelisted_on_every_resource():
    mgr, plex, seer, store, _ = make_multi()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    assert set(plex.ip_rules()) == set(seer.ip_rules()) == {"203.0.113.1"}
    run(mgr.remove("u1", "203.0.113.1"))
    assert plex.ip_rules() == {} and seer.ip_rules() == {}


def test_replacing_an_ip_updates_every_resource():
    mgr, plex, seer, *_ = make_multi()
    for i in (1, 2, 3, 4):
        run(mgr.register("u1", "alice", f"203.0.113.{i}"))
    expected = {"203.0.113.2", "203.0.113.3", "203.0.113.4"}
    assert set(plex.ip_rules()) == set(seer.ip_rules()) == expected


def test_failure_on_second_resource_leaves_no_entry():
    mgr, plex, seer, store, _ = make_multi()
    seer.fail_create = True
    with pytest.raises(PangolinError):
        run(mgr.register("u1", "alice", "203.0.113.1"))
    assert store.entry("u1", "203.0.113.1") is None
    seer.fail_create = False
    run(mgr.reconcile())                    # the half-made rule on Plex is cleaned up
    assert plex.ip_rules() == {} and seer.ip_rules() == {}


def test_new_resource_gets_existing_ips_at_sync():
    mgr, plex, seer, store, _ = make_multi()
    single = AccessManager(store, plex, 3, 100, 899)       # before Seer was added
    run(single.register("u1", "alice", "203.0.113.1"))
    assert seer.ip_rules() == {}
    run(mgr.reconcile())
    assert set(seer.ip_rules()) == {"203.0.113.1"} and len(plex.ip_rules()) == 1


def test_rule_deleted_on_one_resource_removes_the_ip_everywhere():
    mgr, plex, seer, store, sent = make_multi()
    seer.rules = [dict(GOOD_RULES[0], ruleId=40)]        # not empty, so not taken for a glitch
    run(mgr.register("u1", "alice", "203.0.113.1"))
    run(seer.delete_rule(seer.ip_rules()["203.0.113.1"]["ruleId"]))
    run(mgr.reconcile())
    assert plex.ip_rules() == {} and seer.ip_rules() == {}
    assert store.entry("u1", "203.0.113.1") is None
    assert any("deleted in Pangolin" in m and "alice" in m for m in sent)


def test_removed_resource_is_cleaned_up():
    mgr, plex, seer, store, _ = make_multi()
    run(mgr.register("u1", "alice", "203.0.113.1"))
    plex.for_resource = lambda rid: seer                    # client for a no-longer-listed id
    only_plex = AccessManager(store, plex, 3, 100, 899)
    run(only_plex.reconcile())
    assert seer.ip_rules() == {} and set(plex.ip_rules()) == {"203.0.113.1"}
    assert store.rules_on(6) == []


def test_warnings_name_the_resource():
    mgr, plex, seer, *_ = make_multi()
    seer.rules = [{"ruleId": 9, "action": "ACCEPT", "match": "COUNTRY", "value": "FR", "priority": 1, "enabled": True}]
    run(mgr.reconcile())
    assert any(w.startswith("Seer: ACCEPT COUNTRY FR") for w in mgr.warnings)
    assert not any(w.startswith("Plex:") for w in mgr.warnings)


def test_old_database_is_migrated(tmp_path):
    import sqlite3
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.executescript("CREATE TABLE rules (ip TEXT PRIMARY KEY, rule_id INTEGER NOT NULL);"
                      "CREATE TABLE entries (user_id TEXT NOT NULL, username TEXT NOT NULL, plex_id INTEGER,"
                      " ip TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,"
                      " PRIMARY KEY (user_id, ip));"
                      "INSERT INTO entries VALUES ('u1', 'alice', 5, '203.0.113.1', 1, 1);"
                      "INSERT INTO rules VALUES ('203.0.113.1', 77);")
    con.commit(); con.close()
    store = Store(db)
    # Seer listed FIRST: the old rule must still be matched to Plex by its id, not deleted
    plex = FakePangolin(GOOD_RULES + [{"ruleId": 77, "action": "ACCEPT", "match": "IP",
                                       "value": "203.0.113.1", "priority": 100, "enabled": True}], rid=2)
    seer = FakePangolin([], rid=6, name="Seer")
    seer.next_id = 5000
    run(AccessManager(store, [seer, plex], 3, 100, 899).reconcile())
    assert store.entry("u1", "203.0.113.1") is not None
    assert store.rule_for(2, "203.0.113.1") == 77 and [r["ruleId"] for r in plex.rules if r["match"] == "IP"] == [77]
    assert set(seer.ip_rules()) == {"203.0.113.1"}
    assert store.rules_on(0) == []


def test_health_checks_are_hidden_from_the_request_log():
    import logging
    f = main.HideHealthChecks()

    def rec(path):
        return logging.LogRecord("uvicorn.access", logging.INFO, "", 0,
                                 '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:5", "GET", path, "1.1", 200), None)

    assert not f.filter(rec("/healthz"))
    assert f.filter(rec("/")) and f.filter(rec("/callback")) and f.filter(rec("/admin"))
