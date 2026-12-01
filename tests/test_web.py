"""Web layer tests for the browser-side Plex sign-in. No network: plex.tv is mocked."""
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import PlexAuth

PINS = {
    111: {"id": 111, "code": "abcd1234", "authToken": None},   # fresh PIN
    222: {"id": 222, "code": "used", "authToken": "tok"},      # already used
}


def plex_tv(request: httpx.Request) -> httpx.Response:
    m = re.match(r".*/pins/(\d+)$", str(request.url.path))
    if m and int(m.group(1)) in PINS:
        return httpx.Response(200, json=PINS[int(m.group(1))])
    return httpx.Response(404, json={"errors": [{"message": "not found"}]})


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main.settings, "public_url", "http://testserver")
    main.S["plex"] = PlexAuth("client-123", "Plex Access", transport=httpx.MockTransport(plex_tv))
    # No "with": the lifespan (real Pangolin / Plex calls) does not run
    return TestClient(main.app)


def csrf_of(page: str) -> str:
    return re.search(r'data-csrf="([^"]+)"', page).group(1)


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


def test_csp_allows_only_own_script_and_plex(client):
    csp = client.get("/").headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "connect-src 'self' https://plex.tv" in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]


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
    r = client.post("/login/pin", data={"pin_id": "111", "csrf": "wrong"})
    assert r.status_code == 403


def test_login_pin_rejects_unknown_and_used_pins(client):
    token = csrf_of(client.get("/").text)
    assert client.post("/login/pin", data={"pin_id": "999", "csrf": token}).status_code == 400
    assert client.post("/login/pin", data={"pin_id": "222", "csrf": token}).status_code == 400
