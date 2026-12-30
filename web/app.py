"""tap-deploy web page: login through OpenID Connect, then a few buttons.

Runs unprivileged. It can't reach Docker; all it can do is send the fixed
requests that the root helper accepts.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import threading
import time
import tomllib
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import jwt
from flask import Flask, abort, g, redirect, render_template, request, url_for
from itsdangerous import BadSignature, URLSafeTimedSerializer

ACTIONS = ("restart", "update", "rollback")
NEXT_RE = re.compile(r"/(apps/[a-z0-9-]{1,40}(/confirm/(restart|update|rollback))?)?")
VERSION_RE = re.compile(r"\d{1,9}\.\d{1,9}\.\d{1,9}")
NOTES_CACHE, NOTES_MAX = 600, 6000     # seconds; characters per release
# Control characters, those that change the reading direction, and halves of characters
UNPRINTABLE_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f"
                            "\u202a-\u202e\u2066-\u2069\ud800-\udfff]")
SESSION_COOKIE, LOGIN_COOKIE = "__Host-tap-deploy", "__Host-tap-deploy-login"


class LoginError(Exception):
    pass


class HelperError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def fetch_json(url, data=None, headers=None):
    if not url.startswith("https://"):
        raise LoginError("identity provider address is not https")
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with _opener.open(req, timeout=10) as r:
        return json.loads(r.read(1 << 20))


class OIDC:
    def __init__(self, cfg, fetch=fetch_json):
        self.issuer = cfg["issuer"].rstrip("/")
        self.client_id = cfg["client_id"]
        self.secret = cfg["client_secret"]
        self.redirect_uri = cfg["base_url"] + "/callback"
        self.group = cfg["admin_group"]
        self.require_mfa = cfg["require_mfa"]
        self.fetch = fetch
        self._meta = None
        self._keys, self._keys_at = None, 0

    def meta(self):
        if not self._meta:
            m = self.fetch(self.issuer + "/.well-known/openid-configuration")
            if m.get("issuer", "").rstrip("/") != self.issuer:
                raise LoginError("issuer doesn't match")
            self._meta = m
        return self._meta

    def start(self, fresh):
        txn = {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
               "verifier": secrets.token_urlsafe(48), "fresh": fresh, "at": int(time.time())}
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(txn["verifier"].encode()).digest()).rstrip(b"=").decode()
        params = {"response_type": "code", "client_id": self.client_id,
                  "redirect_uri": self.redirect_uri, "scope": "openid profile groups",
                  "state": txn["state"], "nonce": txn["nonce"],
                  "code_challenge": challenge, "code_challenge_method": "S256"}
        if fresh:
            params["prompt"] = "login"
        return self.meta()["authorization_endpoint"] + "?" + urllib.parse.urlencode(params), txn

    def _key(self, kid):
        def find():
            for k in (self._keys or {"keys": []})["keys"]:
                if k.get("kid") == kid and k.get("kty") == "RSA":
                    return jwt.PyJWK(k, algorithm="RS256").key
            return None
        key = find()
        if key is None and time.time() - self._keys_at > 30:
            self._keys, self._keys_at = self.fetch(self.meta()["jwks_uri"]), time.time()
            key = find()
        if key is None:
            raise LoginError("unknown signing key")
        return key

    def finish(self, code, txn):
        """Exchange the code and return the login, or raise LoginError."""
        quote = urllib.parse.quote_plus
        basic = base64.b64encode(f"{quote(self.client_id)}:{quote(self.secret)}".encode())
        tokens = self.fetch(
            self.meta()["token_endpoint"],
            urllib.parse.urlencode({
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": self.redirect_uri, "code_verifier": txn["verifier"]}).encode(),
            {"Authorization": "Basic " + basic.decode(),
             "Content-Type": "application/x-www-form-urlencoded"})
        raw = tokens["id_token"]
        claims = jwt.decode(
            raw, self._key(jwt.get_unverified_header(raw).get("kid")), algorithms=["RS256"],
            audience=self.client_id, issuer=self.meta()["issuer"], leeway=30,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce", "auth_time"]})
        if not hmac.compare_digest(str(claims["nonce"]), txn["nonce"]):
            raise LoginError("nonce doesn't match")
        if claims.get("azp", self.client_id) != self.client_id:
            raise LoginError("token is for another client")
        if self.require_mfa and "mfa" not in (claims.get("amr") or []):
            raise LoginError("login was made without a second factor")
        auth_time = int(claims["auth_time"])
        if txn["fresh"] and auth_time < txn["at"] - 30:
            raise LoginError("identity provider didn't ask for a new login")
        info = self.fetch(self.meta()["userinfo_endpoint"], None,
                          {"Authorization": "Bearer " + tokens["access_token"]})
        if info.get("sub") != claims["sub"]:
            raise LoginError("user info is for another user")
        groups = info.get("groups")
        if not isinstance(groups, list) or self.group not in groups:
            raise LoginError("not in the admin group")
        return {"user": str(info.get("preferred_username") or claims["sub"]),
                "auth_time": min(auth_time, int(time.time()))}


class Sessions:
    """Kept in memory: a restart logs everyone out, and nothing is left on disk."""

    def __init__(self, idle, absolute):
        self.idle, self.absolute = idle, absolute
        self.items, self.lock = {}, threading.Lock()

    @staticmethod
    def _hash(token):
        return hashlib.sha256(token.encode()).digest()

    def create(self, login):
        token, now = secrets.token_urlsafe(32), time.time()
        with self.lock:
            self.items = {k: s for k, s in self.items.items() if self._alive(s, now)}
            self.items[self._hash(token)] = login | {
                "csrf": secrets.token_urlsafe(32), "created": now, "seen": now}
        return token

    def _alive(self, s, now):
        return now - s["seen"] < self.idle and now - s["created"] < self.absolute

    def get(self, token):
        now = time.time()
        with self.lock:
            s = self.items.get(self._hash(token)) if token else None
            if not s or not self._alive(s, now):
                return None
            s["seen"] = now
            return dict(s)

    def drop(self, token):
        with self.lock:
            self.items.pop(self._hash(token or ""), None)


def helper_call(path, timeout=60):
    def call(**req):
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(timeout)
                s.connect(path)
                s.sendall(json.dumps(req).encode() + b"\n")
                with s.makefile("rb") as f:
                    line = f.readline(8 << 20)
            answer = json.loads(line)
        except (OSError, ValueError):
            raise HelperError("The helper on the server doesn't answer.") from None
        if not answer.get("ok"):
            raise HelperError(str(answer.get("error", "unknown error")))
        return answer
    return call


def fetch_releases(repo):
    """The newest releases of a public GitHub repo, without a login."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{urllib.parse.quote(repo)}/releases?per_page=20",
        headers={"Accept": "application/vnd.github+json"})
    with _opener.open(req, timeout=5) as r:
        return json.loads(r.read(4 << 20))


def version_tuple(text):
    ok = isinstance(text, str) and VERSION_RE.fullmatch(text)
    return tuple(int(x) for x in text.split(".")) if ok else None


class Notes:
    """Release notes for the confirm page. They are not signed, so they are only ever shown as
    plain text, and an update never depends on them."""

    def __init__(self, fetch=fetch_releases):
        self.fetch, self.cache, self.lock = fetch, {}, threading.Lock()

    def releases(self, repo):
        with self.lock:
            hit = self.cache.get(repo)
            if hit and time.time() - hit[0] < NOTES_CACHE:
                return hit[1]
        try:
            found = [(r["tag_name"], str(r.get("body") or "")) for r in self.fetch(repo)]
        except (OSError, ValueError, KeyError, TypeError, AttributeError,
                RecursionError, http.client.HTTPException):
            found = None
        with self.lock:
            self.cache[repo] = (time.time(), found)
        return found

    def between(self, a):
        """The notes of every version after the running one, up to the offered one, newest
        first. None if GitHub gave no answer."""
        found = self.releases(a["repo"]) if a["repo"] else None
        if found is None:
            return None
        before, _, after = a["release_tag"].partition(a["latest"])
        running, latest = version_tuple(a["version"]), version_tuple(a["latest"])
        notes = {}
        for tag, body in found:
            if not (isinstance(tag, str) and tag.startswith(before) and tag.endswith(after)):
                continue
            version = tag[len(before):len(tag) - len(after)]
            v = version_tuple(version)
            text = UNPRINTABLE_RE.sub("", body).strip()
            if v and running and running < v <= latest and text:
                notes[v] = {"version": version, "text": text[:NOTES_MAX],
                            "cut": len(text) > NOTES_MAX}
        return [notes[v] for v in sorted(notes, reverse=True)]


def load_config(path):
    with open(path, "rb") as f:
        cfg = tomllib.load(f)
    with open(cfg["client_secret_file"]) as f:
        cfg["client_secret"] = f.read().strip()
    return cfg


def create_app(cfg, helper=None, fetch=fetch_json, releases=fetch_releases):
    cfg = {"admin_group": "admins", "require_mfa": True, "socket": "/run/tap-deploy/helper.sock",
           "idle_minutes": 30, "session_hours": 8, "fresh_minutes": 10,
           "timezone": "UTC", "links": []} | cfg
    cfg["base_url"] = cfg["base_url"].rstrip("/")
    base = urllib.parse.urlsplit(cfg["base_url"])
    if base.scheme != "https" or base.path:
        raise SystemExit("base_url must be https://name without a path")
    if not all(str(x.get("url", "")).startswith("https://") and x.get("title")
               for x in cfg["links"]):
        raise SystemExit("each of the links needs a title and an https:// url")
    tz = ZoneInfo(cfg["timezone"])
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024
    app.jinja_options = {"autoescape": True}
    oidc, notes = OIDC(cfg, fetch), Notes(releases)
    sessions = Sessions(cfg["idle_minutes"] * 60, cfg["session_hours"] * 3600)
    signer = URLSafeTimedSerializer(secrets.token_bytes(32), salt="login")
    call = helper or helper_call(cfg["socket"])
    app.sessions_store, app.oidc = sessions, oidc
    cookie = {"secure": True, "httponly": True, "samesite": "Lax", "path": "/"}

    @app.template_filter("when")
    def when(value):
        if not value:
            return ""
        try:
            t = (datetime.fromtimestamp(value, UTC) if isinstance(value, (int, float))
                 else datetime.fromisoformat(re.sub(r"\.\d+", "", value)))
        except ValueError:
            return ""
        return t.astimezone(tz).strftime("%d.%m.%Y %H:%M") if t.year > 1 else ""

    def is_fresh():
        return time.time() - g.login["auth_time"] < cfg["fresh_minutes"] * 60

    @app.before_request
    def guard():
        g.login = None
        if request.endpoint == "healthz":
            return None
        if request.host != base.netloc:
            abort(400)
        if request.endpoint in ("static", "login", "callback"):
            return None
        g.login = sessions.get(request.cookies.get(SESSION_COOKIE))
        if request.method == "POST":
            if not g.login:
                abort(401)
            if request.headers.get("Origin") != cfg["base_url"]:
                abort(403)
            if not hmac.compare_digest(request.form.get("csrf", "").encode(),
                                       g.login["csrf"].encode()):
                abort(403)
            return None
        if not g.login:
            nxt = request.path if NEXT_RE.fullmatch(request.path) else "/"
            return redirect(url_for("login", next=nxt))
        return None

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        r.headers["Referrer-Policy"] = "same-origin"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        if request.endpoint != "static":
            r.headers["Cache-Control"] = "no-store"
        return r

    def page(name, code=200, **kw):
        return render_template(name, login=g.get("login"), **kw), code

    @app.errorhandler(HelperError)
    def helper_error(e):
        return page("message.html", 502, title="That didn't work", text=str(e))

    for code, text in {400: "Bad request.", 401: "Please log in again.",
                       403: "This request was refused. Go back and try again.",
                       404: "There is nothing here.", 405: "That's not possible.",
                       413: "Too much data.", 500: "Something went wrong."}.items():
        app.register_error_handler(
            code, lambda e, c=code, t=text: page("message.html", c, title="Sorry", text=t))

    def one(name):
        if not re.fullmatch(r"[a-z0-9-]{1,40}", name):
            abort(404)
        try:
            return call(op="status", app=name)["apps"][0]
        except HelperError as e:
            if str(e) == "unknown app":
                abort(404)
            raise

    @app.get("/healthz")
    def healthz():
        return "ok\n", 200, {"Content-Type": "text/plain"}

    @app.get("/login")
    def login():
        nxt = request.args.get("next", "/")
        nxt = nxt if NEXT_RE.fullmatch(nxt) else "/"
        try:
            url, txn = oidc.start(fresh=request.args.get("fresh") == "1")
        except (OSError, ValueError, KeyError, LoginError):
            app.logger.exception("login can't start")
            return page("message.html", 502, title="Login doesn't work right now",
                        text="The login service can't be reached.")
        r = redirect(url)
        r.set_cookie(LOGIN_COOKIE, signer.dumps(txn | {"next": nxt}), max_age=600, **cookie)
        return r

    @app.get("/callback")
    def callback():
        try:
            txn = signer.loads(request.cookies.get(LOGIN_COOKIE, ""), max_age=600)
            if not hmac.compare_digest(request.args.get("state", "").encode(),
                                       txn["state"].encode()):
                raise LoginError("state doesn't match")
            if "code" not in request.args:
                raise LoginError("refused by the login service")
            who = oidc.finish(request.args["code"], txn)
        except (BadSignature, LoginError, jwt.PyJWTError, OSError, ValueError, KeyError,
                TypeError) as e:
            app.logger.warning("login refused: %s: %s", type(e).__name__, e)
            r = app.make_response(page("message.html", 403, title="Login refused",
                                       text="You can't use this page with that login."))
            r.delete_cookie(LOGIN_COOKIE, **cookie)
            return r
        sessions.drop(request.cookies.get(SESSION_COOKIE))
        app.logger.warning("login of %r", who["user"])
        r = redirect(txn["next"])
        r.delete_cookie(LOGIN_COOKIE, **cookie)
        r.set_cookie(SESSION_COOKIE, sessions.create(who), **cookie)
        return r

    @app.post("/logout")
    def logout():
        sessions.drop(request.cookies.get(SESSION_COOKIE))
        g.login = None
        r = app.make_response(page("message.html", title="Logged out",
                                   text="You are logged out of this page."))
        r.delete_cookie(SESSION_COOKIE, **cookie)
        return r

    @app.get("/")
    def index():
        apps = call(op="status")["apps"]
        return page("index.html", apps=apps, links=cfg["links"],
                    busy=any(a["job"] and a["job"]["state"] == "running" for a in apps))

    @app.get("/apps/<name>")
    def detail(name):
        a = one(name)
        return page("app.html", a=a, busy=bool(a["job"] and a["job"]["state"] == "running"))

    @app.post("/apps/<name>/check")
    def check(name):
        one(name)
        call(op="check", app=name)
        return redirect(url_for("detail", name=name), 303)

    @app.get("/apps/<name>/logs")
    def logs(name):
        a = one(name)
        service = request.args.get("service", a["services"][0]["name"])
        lines = request.args.get("lines", "200")
        if service not in [s["name"] for s in a["services"]] or lines not in ("200", "1000"):
            abort(404)
        out = call(op="logs", app=name, service=service, lines=int(lines))["text"]
        out = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]", "", out)
        rows = out.splitlines()[::-1]
        return page("logs.html", a=a, service=service, lines=lines, rows=rows)

    @app.get("/apps/<name>/confirm/<action>")
    def confirm(name, action):
        if action not in ACTIONS:
            abort(404)
        a = one(name)
        if (action == "update" and not a["update_available"]
                or action == "rollback" and not a["previous"]):
            return redirect(url_for("detail", name=name))
        if not is_fresh():
            return redirect(url_for("login", fresh=1, next=request.path))
        return page("confirm.html", a=a, action=action,
                    notes=notes.between(a) if action == "update" else None)

    @app.post("/apps/<name>/<action>")
    def act(name, action):
        if action not in ACTIONS:
            abort(404)
        one(name)
        if not is_fresh():      # a redirect to the login from a POST would be blocked by the CSP
            return page("message.html", 403, title="Please log in again",
                        text="Your login is too old for changes.",
                        link=url_for("login", fresh=1, next=f"/apps/{name}"))
        req = {"op": action, "app": name, "user": g.login["user"]}
        if action == "update":
            req["version"] = request.form.get("version", "")
            if not VERSION_RE.fullmatch(req["version"]):
                abort(400)
        if action == "rollback" and "version" in request.form:
            req["version"] = request.form["version"]
            if "data" in request.form:          # the copy that the page showed
                req["data"] = request.form["data"]
        call(**req)
        return redirect(url_for("detail", name=name), 303)

    return app


def main():
    return create_app(load_config(os.environ.get("TAP_DEPLOY_CONFIG", "/config/web.toml")))
