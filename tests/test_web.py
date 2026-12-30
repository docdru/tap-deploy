import json
import re
import time
import urllib.parse

import app as web
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

BASE, ISS = "https://updates.example.org", "https://auth.example.org"
KEY, OTHER = (rsa.generate_private_key(65537, 2048) for _ in range(2))
HOST = {"base_url": BASE}


class IdP:
    """A stand-in for Authelia; tests change its answers."""
    def __init__(self):
        self.claims, self.info, self.key, self.alg, self.nonce = {}, {}, KEY, "RS256", None

    def __call__(self, url, data=None, headers=None):
        if url.endswith("openid-configuration"):
            return {"issuer": ISS, "authorization_endpoint": ISS + "/authz",
                    "token_endpoint": ISS + "/token", "userinfo_endpoint": ISS + "/userinfo",
                    "jwks_uri": ISS + "/jwks"}
        if url.endswith("/jwks"):
            k = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
            return {"keys": [k | {"kid": "k1", "alg": "RS256"}]}
        if url.endswith("/token"):
            now = int(time.time())
            c = {"iss": ISS, "aud": "tap-deploy", "sub": "u1", "iat": now, "exp": now + 60,
                 "nonce": self.nonce, "auth_time": now, "amr": ["pwd", "otp", "mfa"]} | self.claims
            key = self.key if self.alg != "HS256" else b"x" * 32
            return {"access_token": "at", "id_token": jwt.encode(
                c, None if self.alg == "none" else key, algorithm=self.alg,
                headers={"kid": "k1"})}
        return {"sub": "u1", "preferred_username": "alice", "groups": ["admins"]} | self.info


class FakeHelper:
    def __init__(self):
        self.calls, self.more = [], {}

    def __call__(self, **req):
        self.calls.append(req)
        if req.get("app", "notes") != "notes":
            raise web.HelperError("unknown app")
        if req["op"] == "status":
            return {"apps": [{
                "name": "notes", "title": "Notes <b>", "updatable": True, "error": None,
                "services": [{"name": "web", "state": "running", "health": "healthy",
                              "since": "2026-01-02T03:04:05.123456789Z", "image": "x"}],
                "version": "1.0.0", "latest": "1.1.0", "checked": 1.0, "job": None,
                "repo": "alice/notes", "release_tag": "v1.1.0", "update_available": True,
                "previous": "0.9.0", "interrupted": False,
                "version_unknown": False} | self.more]}
        if req["op"] == "logs":
            return {"text": "one\n\x1b[31m<script>alert(1)</script>\n"}
        return {"started": True}

    notes = ()

    def releases(self, repo):
        assert repo == "alice/notes"
        self.asked = getattr(self, "asked", 0) + 1
        if isinstance(self.notes, Exception):
            raise self.notes
        return self.notes

    def changes(self):
        return [c for c in self.calls if c["op"] not in ("status", "logs")]


@pytest.fixture
def env():
    idp, helper = IdP(), FakeHelper()
    a = web.create_app({"base_url": BASE, "issuer": ISS, "client_id": "tap-deploy",
                        "client_secret": "s"}, helper, idp, helper.releases)
    return a.test_client(), idp, helper, a


def login(c, idp, fresh=False, nxt="/"):
    r = c.get(f"/login?next={nxt}" + ("&fresh=1" if fresh else ""), **HOST)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r.location).query)
    idp.nonce = q["nonce"][0]
    return c.get(f"/callback?code=c&state={q['state'][0]}", **HOST), q


def csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/", **HOST).text)[1]


def post(c, path, origin=BASE, **data):
    return c.post(path, data=data, headers={"Origin": origin} if origin else {}, **HOST)


def test_nothing_without_login(env):
    c, _, helper, _ = env
    for path in ("/", "/apps/notes", "/apps/notes/logs", "/apps/notes/confirm/update"):
        assert c.get(path, **HOST).location.startswith("/login")
    assert post(c, "/apps/notes/restart").status_code == 401
    assert not helper.calls


def test_login_and_cookie_flags(env):
    c, idp, *_ = env
    r, q = login(c, idp, nxt="/apps/notes")
    assert r.location == "/apps/notes" and q["code_challenge_method"] == ["S256"]
    s = next(h for h in r.headers.getlist("Set-Cookie") if h.startswith("__Host-tap-deploy="))
    assert all(x in s for x in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"))
    assert c.get("/", **HOST).status_code == 200


@pytest.mark.parametrize("bad", [
    {"claims": {"amr": ["pwd"]}}, {"claims": {"amr": None}}, {"claims": {"nonce": "x"}},
    {"claims": {"aud": "immich"}}, {"claims": {"iss": "https://evil.example.org"}},
    {"claims": {"exp": 1}}, {"claims": {"azp": "other"}}, {"claims": {"auth_time": None}},
    {"info": {"groups": ["family"]}}, {"info": {"groups": "admins"}}, {"info": {"groups": None}},
    {"info": {"sub": "u2"}}, {"key": OTHER}, {"alg": "none"}, {"alg": "HS256"}])
def test_bad_logins_are_refused(env, bad):
    c, idp, *_ = env
    for k, v in bad.items():
        setattr(idp, k, v)
    r, _ = login(c, idp)
    assert r.status_code == 403
    assert c.get("/", **HOST).status_code == 302


def test_state_must_match(env):
    c, idp, *_ = env
    c.get("/login", **HOST)
    assert c.get("/callback?code=c&state=wrong", **HOST).status_code == 403
    assert c.get("/callback?code=c", **HOST).status_code == 403


def test_open_redirect(env):
    c, idp, *_ = env
    for nxt in ("https://evil.example.org", "//evil.example.org", "/%5Cevil.example.org"):
        r, _ = login(c, idp, nxt=nxt)
        assert r.location == "/"


def test_actions_need_csrf_and_origin(env):
    c, idp, helper, _ = env
    login(c, idp)
    t = csrf(c)
    assert post(c, "/apps/notes/restart").status_code == 403
    assert post(c, "/apps/notes/restart", csrf="é").status_code == 403
    for o in ("https://other.example.org", "null", None):
        assert post(c, "/apps/notes/restart", origin=o, csrf=t).status_code == 403
    assert not helper.changes()
    assert post(c, "/apps/notes/restart", csrf=t).status_code == 303
    assert helper.changes() == [{"op": "restart", "app": "notes", "user": "alice"}]


def test_old_login_must_be_renewed_for_changes(env):
    c, idp, helper, _ = env
    idp.claims = {"auth_time": int(time.time()) - 3600}
    login(c, idp)
    t = csrf(c)
    assert post(c, "/apps/notes/update", csrf=t, version="1.1.0").status_code == 403
    assert "fresh=1" in c.get("/apps/notes/confirm/update", **HOST).location
    assert not helper.changes()
    r, q = login(c, idp, fresh=True)         # provider silently reuses the old login
    assert q["prompt"] == ["login"] and r.status_code == 403
    idp.claims = {}
    login(c, idp, fresh=True)
    assert c.get("/apps/notes/confirm/update", **HOST).status_code == 200


def test_update_passes_only_a_version(env):
    c, idp, helper, _ = env
    login(c, idp)
    t = csrf(c)
    for v in ("", "latest", "1.1.0; id", "1.1.0\n"):
        assert post(c, "/apps/notes/update", csrf=t, version=v).status_code == 400
    assert post(c, "/apps/notes/exec", csrf=t).status_code == 404
    assert post(c, "/apps/other/restart", csrf=t).status_code == 404
    assert not helper.changes()
    post(c, "/apps/notes/update", csrf=t, version="1.1.0", image="evil", app="other")
    assert helper.changes() == [
        {"op": "update", "app": "notes", "user": "alice", "version": "1.1.0"}]


def test_logs_and_titles_are_escaped(env):
    c, idp, *_ = env
    login(c, idp)
    r = c.get("/apps/notes/logs", **HOST)
    assert "<script>" not in r.text and "&lt;script&gt;" in r.text and "\x1b" not in r.text
    assert "Notes &lt;b&gt;" in r.text
    assert "script-src" not in r.headers["Content-Security-Policy"]
    assert r.headers["Content-Security-Policy"].startswith("default-src 'none'")
    assert r.headers["Cache-Control"] == "no-store"


def test_logout_and_idle_end_the_session(env):
    c, idp, _, a = env
    login(c, idp)
    assert post(c, "/logout", csrf=csrf(c)).status_code == 200
    assert c.get("/", **HOST).status_code == 302
    login(c, idp)
    for s in a.sessions_store.items.values():
        s["seen"] -= 31 * 60
    assert c.get("/", **HOST).status_code == 302


def test_other_host_name_is_refused(env):
    c, *_ = env
    assert c.get("/", base_url="https://evil.example.org").status_code == 400


def confirm_page(env, notes):
    c, idp, helper, _ = env
    helper.notes = notes
    login(c, idp, fresh=True)
    r = c.get("/apps/notes/confirm/update", **HOST)
    assert r.status_code == 200 and "<button class=\"main\">Update</button>" in r.text
    return r.text


def test_go_back_asks_what_happens_to_the_data(env):
    c, idp, helper, _ = env
    login(c, idp)
    t = csrf(c)
    text = c.get("/apps/notes/confirm/rollback", **HOST).text
    assert "Only the program goes back" in text and 'name="data"' not in text
    helper.more = {"previous_data": 1767323045.0, "previous_copy": "20260102-030405-000001"}
    text = c.get("/apps/notes/confirm/rollback", **HOST).text
    assert "Go back, keep today" in text and "Go back with the data from 02.01.2026" in text
    assert 'name="data" value="20260102-030405-000001"' in text
    post(c, "/apps/notes/rollback", csrf=t, version="0.9.0")
    post(c, "/apps/notes/rollback", csrf=t, version="0.9.0", data="20260102-030405-000001")
    assert [(r["version"], r.get("data")) for r in helper.changes()] == [
        ("0.9.0", None), ("0.9.0", "20260102-030405-000001")]
    helper.more |= {"interrupted": True, "previous_data": None}
    text = c.get("/apps/notes/confirm/rollback", **HOST).text
    assert "undoes the interrupted change" in text and 'name="version"' not in text


def test_notes_of_all_skipped_versions_as_plain_text(env):
    text = confirm_page(env, [
        {"tag_name": "v1.0.5", "body": "older fix"},
        {"tag_name": "v1.1.0", "body": "<script>x</script> [a](https://evil.example.org)\u202e\x1b"},
        {"tag_name": "v1.0.0", "body": "already running"},
        {"tag_name": "v1.2.0", "body": "not offered yet"},
        {"tag_name": "v1.1.0-rc1", "body": "test version"},
        {"tag_name": "other-1.0.6", "body": "other product"},
        {"tag_name": "v1.0.7", "body": None}])
    assert text.index("&lt;script&gt;x&lt;/script&gt; [a](https://evil") < text.index("older fix")
    assert not re.search("<script|href=.https://evil|\u202e|\x1b", text)
    for other in ("already running", "not offered", "test version", "other product", "1.0.7"):
        assert other not in text
    env[0].get("/apps/notes/confirm/update", **HOST)
    assert env[2].asked == 1                    # kept for a while


def test_long_notes_are_cut(env):
    text = confirm_page(env, [{"tag_name": "v1.1.0", "body": "x" * 100000}])
    assert "[cut]" in text and len(text) < 10000


@pytest.mark.parametrize("notes", [
    OSError("down"), TimeoutError(), ValueError("not JSON"), {"message": "Not Found"},
    [{"body": "x"}], [None], None, 5, RecursionError()])
def test_update_works_without_notes(env, notes):
    assert "be read right now" in confirm_page(env, notes)


def test_notes_with_half_a_character(env):
    assert "goodtext" in confirm_page(env, [{"tag_name": "v1.1.0", "body": "good\ud800text"}])


def test_no_notes_written(env):
    assert "has no release notes" in confirm_page(env, [])


def test_notes_only_after_a_login(env):
    env[0].get("/apps/notes/confirm/update", **HOST)
    assert not hasattr(env[2], "asked")


def with_links(links):
    helper = FakeHelper()
    return web.create_app({"base_url": BASE, "issuer": ISS, "client_id": "tap-deploy",
                           "client_secret": "s", "links": links}, helper, IdP()).test_client()


def test_links_from_the_config():
    c = with_links([{"title": "Checks <b>", "url": "https://git.example.org/checks"}])
    assert "Checks" not in c.get("/", **HOST).text          # not before the login
    login(c, c.application.oidc.fetch)
    assert ('<a href="https://git.example.org/checks" rel="noreferrer">Checks &lt;b&gt;</a>'
            in c.get("/", **HOST).text)


@pytest.mark.parametrize("link", [
    {"title": "x", "url": "javascript:alert(1)"}, {"title": "x"}, {"url": "https://example.org"}])
def test_bad_links_stop_the_start(link):
    with pytest.raises(SystemExit):
        with_links([link])


def test_hint_for_an_app_that_is_not_updated_from_here(env):
    c, idp, helper, _ = env
    helper.more = {"updatable": False, "watched": True, "newer_out": True, "previous": None,
                   "update_available": False, "repo": None, "release_tag": None,
                   "notes": "https://example.org/notes"}
    login(c, idp, fresh=True)
    assert "1.1.0 available" in c.get("/", **HOST).text
    text = c.get("/apps/notes", **HOST).text
    assert "1.1.0 is available" in text and 'href="https://example.org/notes"' in text
    assert "Check for updates" in text and "confirm/update" not in text
    assert c.get("/apps/notes/confirm/update", **HOST).location == "/apps/notes"


def test_an_unsigned_app_says_so_and_waits(env):
    c, idp, helper, _ = env
    helper.more = {"unsigned": True, "repo": None, "notes": "https://example.org/notes",
                   "replaced": True}
    login(c, idp, fresh=True)
    text = c.get("/apps/notes/confirm/update", **HOST).text
    assert "is not signed" in text and "signature is checked" not in text
    assert "was also replaced" in text and 'href="https://example.org/notes"' in text
    assert "github.com" not in text and "on their own page" in text
    helper.more["notes"] = None
    text = c.get("/apps/notes/confirm/update", **HOST).text
    assert "No address for release notes" in text and "right now" not in text
    # The maker's tags may look different from ours, so the link goes to the list.
    helper.more |= {"repo": "alice/notes",
                    "notes": "https://github.com/alice/notes/releases"}
    text = c.get("/apps/notes/confirm/update", **HOST).text
    assert 'href="https://github.com/alice/notes/releases"' in text and "/releases/tag/" not in text
    helper.more |= {"waits_until": 1_800_000_000, "update_available": False}
    assert "1.1.0 is waiting" in c.get("/", **HOST).text
    text = c.get("/apps/notes", **HOST).text
    assert "from 15.01.2027" in text and "wait started again" in text
    assert "confirm/update" not in text
