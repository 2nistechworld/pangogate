"""Web layer tests (sign-in, CSRF, admin rights, rate limiting, headers).
No network: plex.tv is simulated."""
import re
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import PlexAuth, RateLimiter, Store

SERVER = "0123456789abcdef0123456789abcdef01234567"


class FakePlexTv:
    """Minimal plex.tv: PIN 111 is fresh until approved; PIN 222 is already used."""

    def __init__(self):
        self.approved = False
        self.user = {"id": 5, "uuid": "u5", "username": "alice", "title": "Alice"}
        self.owned = False
        self.has_access = True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if m := re.match(r".*/pins/(\d+)$", path):
            pin = int(m.group(1))
            if pin == 111:
                return httpx.Response(200, json={"id": 111, "code": "abcd1234",
                                                 "authToken": "tok" if self.approved else None})
            if pin == 222:
                return httpx.Response(200, json={"id": 222, "code": "used", "authToken": "tok"})
            return httpx.Response(404, json={})
        if path.endswith("/user"):
            return httpx.Response(200, json=self.user)
        if path.endswith("/resources"):
            res = [{"clientIdentifier": SERVER, "provides": "server", "owned": self.owned}]
            return httpx.Response(200, json=res if self.has_access else [])
        return httpx.Response(404, json={})


@pytest.fixture
def plextv():
    return FakePlexTv()


@pytest.fixture
def client(monkeypatch, plextv):
    monkeypatch.setattr(main.settings, "public_url", "http://testserver")
    monkeypatch.setattr(main.settings, "admins", set())
    monkeypatch.setattr(main, "LIMITER", RateLimiter(100))
    main.S.update(plex=PlexAuth("client-123", "PangoGate", transport=httpx.MockTransport(plextv)),
                  store=Store(Path(tempfile.mkdtemp()) / "t.db"), server_id=SERVER,
                  mgr=type("Mgr", (), {"warnings": [], "names": {}, "pgs": []})())
    # No "with": the lifespan (real Pangolin / Plex calls) does not run
    return TestClient(main.app)


def csrf_of(page: str) -> str:
    return re.search(r'(?:data-csrf|name="csrf" value)="([^"]+)"', page).group(1)


def sign_in(client, plextv) -> str:
    """Go through the browser sign-in; returns the signed-in page."""
    token = csrf_of(client.get("/").text)
    assert client.post("/login/pin", data={"pin_id": "111", "csrf": token}).status_code == 200
    plextv.approved = True
    return client.get("/callback").text  # follows the redirect to /


# ---------------------------------------------------------------- page & script

def test_page_has_script_and_data(client):
    page = client.get("/").text
    assert '<script src="/static/login.js" defer></script>' in page
    assert 'data-client-id="client-123"' in page
    assert 'href="/login"' in page                     # no-JS fallback stays
    assert csrf_of(page)


def test_script_is_served(client):
    r = client.get("/static/login.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert "plex.tv/api/v2/pins" in r.text
    assert r.headers["cache-control"] == "no-cache"


def test_security_headers(client, monkeypatch):
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "connect-src 'self' https://plex.tv" in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert r.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in r.headers          # http PUBLIC_URL
    monkeypatch.setattr(main.settings, "public_url", "https://access.example.com")
    assert client.get("/healthz").headers["strict-transport-security"] == "max-age=31536000"


# ---------------------------------------------------------------- CSRF

def test_login_pin_returns_plex_auth_url(client):
    token = csrf_of(client.get("/").text)
    r = client.post("/login/pin", data={"pin_id": "111", "csrf": token})
    assert r.status_code == 200
    url = r.json()["auth_url"]
    assert url.startswith("https://app.plex.tv/auth#?")
    assert "code=abcd1234" in url and "clientID=client-123" in url
    assert "forwardUrl=http%3A%2F%2Ftestserver%2Fcallback" in url


def test_login_pin_rejects_forged_request(client):
    client.get("/")
    assert client.post("/login/pin", data={"pin_id": "111", "csrf": "wrong"}).status_code == 403


def test_login_pin_rejects_empty_token_without_session(client):
    # Cross-site POST: no session cookie and an empty token must not match
    assert client.post("/login/pin", data={"pin_id": "111", "csrf": ""}).status_code == 403
    assert client.post("/login/pin", data={"pin_id": "111"}).status_code == 403


def test_login_pin_rejects_unknown_and_used_pins(client):
    token = csrf_of(client.get("/").text)
    assert client.post("/login/pin", data={"pin_id": "999", "csrf": token}).status_code == 400
    assert client.post("/login/pin", data={"pin_id": "222", "csrf": token}).status_code == 400


def test_signed_in_actions_reject_empty_token(client, plextv):
    sign_in(client, plextv)
    assert client.post("/register", data={"csrf": ""}).status_code == 403
    assert client.post("/remove", data={"ip": "1.2.3.4"}).status_code == 403


def test_logout_needs_token_when_signed_in(client, plextv):
    page = sign_in(client, plextv)
    assert "Sign out" in page
    assert client.post("/logout", data={}).status_code == 403          # forged
    r = client.post("/logout", data={"csrf": csrf_of(page)}, follow_redirects=False)
    assert r.status_code == 303
    assert "Sign in with Plex" in client.get("/").text


def test_logout_ends_the_session_on_the_server(client, plextv):
    sign_in(client, plextv)
    stolen = client.cookies.get("pangogate")
    page = client.get("/").text
    client.post("/logout", data={"csrf": csrf_of(page)})
    client.cookies.set("pangogate", stolen)          # replay the cookie from before logout
    assert "Sign in with Plex" in client.get("/").text
    assert client.post("/register", data={"csrf": csrf_of(page)}).status_code == 401


def test_cookie_carries_no_user_data(client, plextv):
    import base64
    sign_in(client, plextv)
    payload = client.cookies.get("pangogate").split(".")[0]
    data = base64.b64decode(payload + "=" * (-len(payload) % 4)).decode()
    assert "alice" not in data and '"sid"' in data and '"user"' not in data


def test_session_ended_server_side_signs_out(client, plextv):
    sign_in(client, plextv)
    store = main.S["store"]
    assert store.session_count() == 1
    store.db.execute("DELETE FROM sessions")             # e.g. user revoked by the hourly check
    assert "Sign in with Plex" in client.get("/").text
    assert client.get("/admin").status_code == 401


def test_sign_in_replaces_the_previous_session(client, plextv):
    sign_in(client, plextv)
    plextv.approved = False
    sign_in(client, plextv)
    assert main.S["store"].session_count() == 1


def test_logout_without_session_just_redirects(client):
    assert client.post("/logout", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------- access & admin

def test_account_without_access_is_refused(client, plextv):
    plextv.has_access = False
    page = sign_in(client, plextv)
    assert "have access to this server" in page and "Sign out" not in page


def test_footer_only_when_signed_in(client, plextv, monkeypatch):
    monkeypatch.setattr(main, "APP_VERSION", "9.9.9")
    assert "version 9.9.9" not in client.get("/").text
    page = sign_in(client, plextv)
    assert "version 9.9.9" in page and 'href="https://github.com/2nistechworld/pangogate"' in page


def test_owner_is_admin(client, plextv):
    plextv.owned = True
    assert "Admin" in sign_in(client, plextv)


def test_owned_must_be_a_real_true(client, plextv):
    plextv.owned = "0"                      # truthy string: must not grant admin
    sign_in(client, plextv)
    assert client.get("/admin").status_code == 403


def test_admin_users_match_username_not_title(client, plextv, monkeypatch):
    monkeypatch.setattr(main.settings, "admins", {"bob"})
    plextv.user = {"id": 7, "uuid": "u7", "username": "", "title": "bob"}   # look-alike title
    sign_in(client, plextv)
    assert client.get("/admin").status_code == 403


def test_admin_users_by_username(client, plextv, monkeypatch):
    monkeypatch.setattr(main.settings, "admins", {"bob"})
    plextv.user = {"id": 8, "uuid": "u8", "username": "Bob", "title": "Robert"}
    sign_in(client, plextv)
    assert client.get("/admin").status_code == 200


# ---------------------------------------------------------------- rate limiting

def test_sign_in_is_rate_limited_per_ip(client, monkeypatch):
    monkeypatch.setattr(main, "LIMITER", RateLimiter(3))
    token = csrf_of(client.get("/").text)
    codes = [client.post("/login/pin", data={"pin_id": "111", "csrf": token}).status_code
             for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_rate_limiter_window():
    rl = RateLimiter(2, window=0.2)
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a")
    assert rl.allow("b")                     # other keys are independent
    import time
    time.sleep(0.25)
    assert rl.allow("a")                     # window passed
    assert RateLimiter(0).allow("x")         # 0 = off
