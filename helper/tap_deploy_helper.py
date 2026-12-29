#!/usr/bin/env python3
"""tap-deploy helper: the only privileged part of tap-deploy.

Runs as root on the host and listens on a Unix socket. The unprivileged web
container may ask for a handful of fixed operations on apps that root listed in
the config file. No request can carry a command, a path, an image name or a
compose option: apps are looked up by name and everything else comes from the
config. Python standard library only.
"""

import datetime
import json
import logging
import os
import re
import shutil
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOG = logging.getLogger("tap-deploy")

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
APP_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
SERVICE_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
VERSION_RE = re.compile(r"(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_RE = re.compile(
    r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+")
WORKFLOW_RE = re.compile(
    r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml")
TAG_TEMPLATE_RE = re.compile(r"[A-Za-z0-9._-]*\{version\}[A-Za-z0-9._-]*")
COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
OVERRIDE_FILES = ("compose.override.yml", "compose.override.yaml",
                  "docker-compose.override.yml", "docker-compose.override.yaml")
OVERRIDE = "compose.override.yml"
OVERRIDE_MARK = "# Written by tap-deploy. Do not edit: the next update replaces this file.\n"
MAX_REQUEST = 4096
MAX_LOG_BYTES = 512 * 1024
MAX_LOG_LINES = 1000
KEEP_BACKUPS = 5
CHECK_CACHE = 60
MANIFEST_TYPES = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json"))


class Refused(Exception):
    """An expected failure whose text may be shown to the admin."""


# ---------------------------------------------------------------- config

def only_root_writes(path, uid=0):
    """Refuse a path that someone other than root could change."""
    path = Path(path)
    for p in (path, *path.parents):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            raise Refused(f"{p} is a symbolic link")
        if st.st_uid not in (0, uid):
            raise Refused(f"{p} is not owned by root")
        sticky_dir = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
        if st.st_mode & 0o022 and not sticky_dir:
            raise Refused(f"{p} is writable by group or others")


class App:
    def __init__(self, name, raw):
        def need(cond, msg):
            if not cond:
                raise Refused(f"config, app {name!r}: {msg}")

        need(APP_RE.fullmatch(name), "names use a-z, 0-9 and '-' only")
        unknown = set(raw) - {"title", "dir", "services", "update"}
        need(not unknown, f"unknown settings {sorted(unknown)}")
        self.name = name
        self.title = str(raw.get("title", name))
        need(isinstance(raw.get("dir"), str) and os.path.isabs(raw["dir"]),
             "'dir' must be an absolute path")
        self.dir = Path(os.path.normpath(raw["dir"]))
        self.services = raw.get("services")
        need(isinstance(self.services, list) and self.services
             and all(isinstance(s, str) and SERVICE_RE.fullmatch(s) for s in self.services),
             "'services' must list compose service names")

        up = raw.get("update")
        self.updatable = up is not None
        if not self.updatable:
            return
        unknown = set(up) - {"workflow", "images", "git_tag", "image_tag", "backup",
                             "health_timeout", "health_url"}
        need(not unknown, f"unknown update settings {sorted(unknown)}")
        self.workflow = up.get("workflow", "")
        need(WORKFLOW_RE.fullmatch(self.workflow),
             "'workflow' must look like owner/repo/.github/workflows/release.yml")
        self.images = up.get("images")
        need(isinstance(self.images, dict) and self.images, "'images' is missing")
        for svc, image in self.images.items():
            need(svc in self.services, f"image for unlisted service {svc!r}")
            need(isinstance(image, str) and IMAGE_RE.fullmatch(image)
                 and ("." in image.split("/")[0] or ":" in image.split("/")[0]),
                 f"image {image!r} must be registry/name without a tag")
        self.git_tag = up.get("git_tag", "v{version}")
        self.image_tag = up.get("image_tag", "{version}")
        for t in (self.git_tag, self.image_tag):
            need(isinstance(t, str) and TAG_TEMPLATE_RE.fullmatch(t),
                 "tag templates need exactly one {version}")
        self.backup = up.get("backup", [])
        need(isinstance(self.backup, list) and all(
            isinstance(b, str) and b and not os.path.isabs(b)
            and ".." not in Path(b).parts for b in self.backup),
            "'backup' paths are relative to 'dir'")
        self.health_timeout = up.get("health_timeout", 90)
        need(isinstance(self.health_timeout, int) and 10 <= self.health_timeout <= 900,
             "'health_timeout' must be 10 to 900 seconds")
        self.health_url = up.get("health_url")
        need(self.health_url is None
             or re.fullmatch(r"http://127\.0\.0\.1:\d{1,5}/\S*", str(self.health_url)),
             "'health_url' must start with http://127.0.0.1:<port>/")

    @property
    def repo(self):
        return "/".join(self.workflow.split("/")[:2])

    def identity(self, version):
        """The one signer accepted for this version: the release workflow at its git tag."""
        tag = self.git_tag.replace("{version}", version)
        return f"https://github.com/{self.workflow}@refs/tags/{tag}"


class Config:
    def __init__(self, path):
        only_root_writes(path)
        raw = tomllib.loads(Path(path).read_text())
        h = raw.get("helper", {})
        unknown = set(raw) - {"helper", "apps"} | set(h) - {
            "socket", "web_uid", "state_dir", "cosign", "docker", "docker_config",
            "trusted_root"}
        if unknown:
            raise Refused(f"config: unknown settings {sorted(unknown)}")
        self.socket = h.get("socket", "/run/tap-deploy/helper.sock")
        self.web_uid = h.get("web_uid")
        if not isinstance(self.web_uid, int) or self.web_uid <= 0:
            raise Refused("config: 'web_uid' must be the web container's (non-root) UID")
        self.state_dir = Path(h.get("state_dir", "/opt/tap-deploy/state"))
        self.cosign = h.get("cosign", "/usr/local/bin/cosign")
        self.docker = h.get("docker", "/usr/bin/docker")
        self.docker_config = h.get("docker_config")
        self.trusted_root = h.get("trusted_root")
        self.apps = {n: App(n, a) for n, a in raw.get("apps", {}).items()}
        if not self.apps:
            raise Refused("config: no apps listed")


# ---------------------------------------------------------------- registry

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def parse_version(text):
    return tuple(int(x) for x in text.split(".")) if VERSION_RE.fullmatch(text or "") else None


class Registry:
    """Just enough of the registry API to list tags and resolve a tag to a digest."""

    def __init__(self, image, docker_config=None):
        host, self.name = image.split("/", 1)
        self.key = host
        self.host = "registry-1.docker.io" if host == "docker.io" else host
        self.auth = None
        self.basic = self._basic(docker_config)

    def _basic(self, docker_config):
        if not docker_config:
            return None
        try:
            auths = json.loads((Path(docker_config) / "config.json").read_text())["auths"]
        except (OSError, ValueError, KeyError):
            return None
        key = "https://index.docker.io/v1/" if self.key == "docker.io" else self.key
        return (auths.get(key) or {}).get("auth")

    def _token(self, challenge):
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = urllib.parse.urlsplit(params.get("realm", ""))
        allowed = {self.host} | ({"auth.docker.io"} if self.key == "docker.io" else set())
        if realm.scheme != "https" or realm.netloc not in allowed:
            raise Refused(f"{self.host} asks for a login at an unexpected address")
        query = urllib.parse.urlencode({"service": params.get("service", ""),
                                        "scope": f"repository:{self.name}:pull"})
        req = urllib.request.Request(f"{realm.geturl()}?{query}")
        if self.basic:
            req.add_header("Authorization", f"Basic {self.basic}")
        with _opener.open(req, timeout=20) as r:
            d = json.loads(r.read(1 << 20))
        return d.get("token") or d.get("access_token")

    def _get(self, path, method="GET"):
        for attempt in (1, 2):
            req = urllib.request.Request(f"https://{self.host}{path}", method=method)
            req.add_header("Accept", MANIFEST_TYPES if "/manifests/" in path
                           else "application/json")
            if self.auth:
                req.add_header("Authorization", f"Bearer {self.auth}")
            try:
                with _opener.open(req, timeout=20) as r:
                    return r.headers, r.read(8 << 20)
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 1:
                    self.auth = self._token(e.headers.get("WWW-Authenticate", ""))
                    continue
                if e.code == 404:
                    return None, b""
                raise Refused(f"{self.host} answered {e.code} for {self.name}") from None

    def tags(self):
        path, found = f"/v2/{self.name}/tags/list?n=1000", []
        for _ in range(50):
            headers, body = self._get(path)
            if headers is None:
                raise Refused(f"{self.name} not found on {self.host}")
            found += json.loads(body).get("tags") or []
            m = re.match(r'<([^>]+)>;\s*rel="?next"?', headers.get("Link", ""))
            if not m:
                return found
            nxt = urllib.parse.urlsplit(urllib.parse.urljoin(f"https://{self.host}{path}", m[1]))
            if nxt.netloc != self.host:
                raise Refused(f"{self.host} sent an unexpected next page")
            path = f"{nxt.path}?{nxt.query}"
        raise Refused(f"{self.name} has too many tags")

    def digest(self, tag):
        headers, _ = self._get(f"/v2/{self.name}/manifests/{urllib.parse.quote(tag)}", "HEAD")
        digest = (headers or {}).get("Docker-Content-Digest", "")
        if not DIGEST_RE.fullmatch(digest):
            raise Refused(f"no digest for {self.name}:{tag}")
        return digest


# ---------------------------------------------------------------- files

def write_atomic(path, text, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tap-deploy-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def app_file(app, rel):
    """A plain file below the app's folder. The app's container may own that folder,
    so links that would lead root elsewhere are refused. Call only while it is stopped."""
    path = app.dir / rel
    if os.path.realpath(path.parent) != str(path.parent):
        raise Refused(f"backup path {rel} goes through a symbolic link")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return path, None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise Refused(f"backup path {rel} is not a plain file")
    return path, st


def copy_file(src, dst, st):
    """Copy via a new file next to dst, keeping owner and mode; never follows links."""
    fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    fd, tmp = tempfile.mkstemp(dir=dst.parent, prefix=".tap-deploy-")
    try:
        with os.fdopen(fd_in, "rb") as fin, os.fdopen(fd, "wb") as fout:
            shutil.copyfileobj(fin, fout, 1 << 20)
            os.fchown(fout.fileno(), st.st_uid, st.st_gid)
            os.fchmod(fout.fileno(), stat.S_IMODE(st.st_mode))
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, dst)
    except BaseException:
        os.unlink(tmp)
        raise


# ---------------------------------------------------------------- jobs

class Job:
    def __init__(self, action, user, version=None):
        self.action, self.user, self.version = action, user, version
        self.state, self.steps = "running", []
        self.started, self.finished = time.time(), None

    def step(self, text):
        LOG.info("job %s: %s", self.action, text)
        self.steps.append(text)

    def public(self):
        return {"action": self.action, "user": self.user, "version": self.version,
                "state": self.state, "steps": list(self.steps),
                "started": self.started, "finished": self.finished}


class Helper:
    def __init__(self, config):
        self.cfg = config
        self.lock = threading.Lock()      # one change at a time, over all apps
        self.jobs, self.latest = {}, {}
        self.check_locks = {n: threading.Lock() for n in config.apps}
        config.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        only_root_writes(config.state_dir)
        for sub in ("backups", "cosign", "apps"):
            (config.state_dir / sub).mkdir(exist_ok=True, mode=0o700)

    # -- commands

    def run(self, argv, timeout, cwd="/", check=True, limit=None):
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "HOME": str(self.cfg.state_dir / "cosign"), "LANG": "C.UTF-8"}
        if self.cfg.docker_config:
            env["DOCKER_CONFIG"] = self.cfg.docker_config
        for k in ("HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"):
            if k in os.environ:
                env[k] = os.environ[k]
        try:
            p = subprocess.run([str(a) for a in argv], cwd=cwd, env=env, timeout=timeout,
                               stdin=subprocess.DEVNULL, capture_output=True)
        except subprocess.TimeoutExpired:
            raise Refused(f"{Path(argv[0]).name} {argv[1]} took longer than {timeout} s") from None
        out = p.stdout[-limit:] if limit else p.stdout
        if check and p.returncode:
            err = p.stderr.decode(errors="replace").strip()[-600:]
            LOG.error("%s failed (%s): %s", argv, p.returncode, err)
            raise Refused(f"{Path(argv[0]).name} {argv[1]} failed: {err}")
        return out.decode(errors="replace")

    def compose(self, app, *args, timeout=120, **kw):
        self.check_dir(app)
        return self.run([self.cfg.docker, "compose", *args], timeout, cwd=app.dir, **kw)

    def check_dir(self, app):
        """Whoever can edit the compose file controls the host, so only root may."""
        base = [app.dir / f for f in COMPOSE_FILES if os.path.lexists(app.dir / f)]
        if not base:
            raise Refused(f"no compose file in {app.dir}")
        over = [app.dir / f for f in OVERRIDE_FILES if os.path.lexists(app.dir / f)]
        for f in base + over + [p for p in [app.dir / ".env"] if os.path.lexists(p)]:
            only_root_writes(f)
        if app.updatable:
            for f in over:
                if f.name != OVERRIDE or not f.read_text().startswith(OVERRIDE_MARK):
                    raise Refused(f"{f} is not from tap-deploy; "
                                  "merge it into the compose file first")

    # -- state

    def load(self, app):
        try:
            return json.loads((self.cfg.state_dir / "apps" / f"{app.name}.json").read_text())
        except FileNotFoundError:
            return {}

    def save(self, app, state):
        write_atomic(self.cfg.state_dir / "apps" / f"{app.name}.json",
                     json.dumps(state, indent=1))

    def containers(self, app, all_states=True):
        ids = self.compose(app, "ps", "-a", "-q", *app.services).split()
        if not ids:
            return {}
        found = {}
        for c in json.loads(self.run([self.cfg.docker, "inspect", *ids], 30)):
            labels = c["Config"].get("Labels") or {}
            if labels.get("com.docker.compose.oneoff") == "True":
                continue
            found[labels.get("com.docker.compose.service")] = c
        return found

    def current(self, app, containers, state):
        """Running version: from our own record, else image label, else image tag."""
        svc = next(iter(app.images)) if app.updatable else app.services[0]
        c = containers.get(svc)
        if not c:
            return None
        image = c["Config"]["Image"]
        cur = state.get("current")
        if cur and cur["pins"].get(svc) == image:
            return cur["version"]
        label = (c["Config"].get("Labels") or {}).get("org.opencontainers.image.version")
        tail = image.split("@")[0].rsplit("/", 1)[-1]
        tag = tail.split(":", 1)[1] if ":" in tail else "latest"
        for v in (label, tag):
            if v and parse_version(v.removeprefix("v")):
                return v.removeprefix("v")
        return tag

    # -- read-only operations

    def status_one(self, app):
        job = self.jobs.get(app.name)
        latest = self.latest.get(app.name)
        d = {"name": app.name, "title": app.title, "updatable": app.updatable,
             "services": [], "version": None, "error": None,
             "job": job.public() if job else None,
             "latest": latest and latest["version"], "checked": latest and latest["at"],
             "repo": app.repo if app.updatable else None, "release_tag": None,
             "update_available": False, "previous": None, "interrupted": False}
        try:
            state = self.load(app)
            cs = self.containers(app)
            for s in app.services:
                c = cs.get(s)
                st = c["State"] if c else {}
                d["services"].append({
                    "name": s, "state": st.get("Status", "missing"),
                    "health": (st.get("Health") or {}).get("Status"),
                    "since": st.get("StartedAt"), "image": c["Config"]["Image"] if c else None})
            d["version"] = self.current(app, cs, state)
            if app.updatable:
                d["previous"] = (state.get("previous") or {}).get("version")
                d["interrupted"] = bool(state.get("pending")) and not (
                    job and job.state == "running")
                if latest:
                    d["release_tag"] = app.git_tag.replace("{version}", latest["version"])
                    cur = parse_version(d["version"])
                    d["update_available"] = cur is None or parse_version(latest["version"]) > cur
        except Refused as e:
            d["error"] = str(e)
        return d

    def op_status(self, req):
        apps = [self.app(req)] if "app" in req else list(self.cfg.apps.values())
        return {"apps": [self.status_one(a) for a in apps]}

    def op_logs(self, req):
        app = self.app(req)
        service, lines = req.get("service", app.services[0]), req.get("lines", 200)
        if service not in app.services:
            raise Refused("unknown service")
        if type(lines) is not int or not 1 <= lines <= MAX_LOG_LINES:
            raise Refused("bad number of lines")
        text = self.compose(app, "logs", "--no-color", "--no-log-prefix", "--timestamps",
                            "--tail", str(lines), service, timeout=30, limit=MAX_LOG_BYTES)
        return {"service": service, "text": text}

    def newest(self, app, fresh=False):
        with self.check_locks[app.name]:
            hit = self.latest.get(app.name)
            if hit and not fresh and time.time() - hit["at"] < CHECK_CACHE:
                return hit["version"]
            common = None
            pre, post = app.image_tag.split("{version}")
            for image in app.images.values():
                try:
                    tags = Registry(image, self.cfg.docker_config).tags()
                except (OSError, ValueError) as e:
                    raise Refused(f"can't read the versions of {image}: {e}") from None
                vs = {t[len(pre):len(t) - len(post) or None] for t in tags
                      if t.startswith(pre) and t.endswith(post)}
                vs = {v for v in vs if parse_version(v)}
                common = vs if common is None else common & vs
            if not common:
                raise Refused("the registry has no release version (like 1.2.3) of this app")
            version = max(common, key=parse_version)
            self.latest[app.name] = {"version": version, "at": time.time()}
            return version

    def op_check(self, req):
        return {"latest": self.newest(self.app(req, update=True))}

    # -- changes

    def app(self, req, update=False):
        name = req.get("app")
        app = self.cfg.apps.get(name) if isinstance(name, str) else None
        if not app:
            raise Refused("unknown app")
        if update and not app.updatable:
            raise Refused("updates are not set up for this app")
        return app

    def start(self, app, job, work):
        if not self.lock.acquire(blocking=False):
            raise Refused("another change is still running")
        LOG.info("user %s starts %s of %s %s", job.user, job.action, app.name, job.version or "")
        self.jobs[app.name] = job

        def body():
            try:
                work()
                job.state = "done"
            except Refused as e:
                job.step(str(e))
                job.state = "failed"
            except Exception:  # noqa: BLE001
                LOG.exception("job crashed")
                job.step("internal error, see journalctl -u tap-deploy-helper")
                job.state = "failed"
            finally:
                job.finished = time.time()
                LOG.info("%s of %s: %s", job.action, app.name, job.state)
                self.lock.release()
        try:
            threading.Thread(target=body, daemon=False).start()
        except BaseException:
            self.lock.release()
            raise
        return {"started": True}

    @staticmethod
    def user(req):
        return re.sub(r"[^A-Za-z0-9._@-]", "?", str(req.get("user", "?")))[:64]

    def op_restart(self, req):
        app = self.app(req)
        job = Job("restart", self.user(req))

        def work():
            job.step("Restarting")
            self.compose(app, "restart", *app.services, timeout=300)
            job.step("Restarted")
        return self.start(app, job, work)

    def op_update(self, req):
        app = self.app(req, update=True)
        version = req.get("version")
        if not isinstance(version, str) or not parse_version(version):
            raise Refused("bad version")
        job = Job("update", self.user(req), version)
        return self.start(app, job, lambda: self.update(app, version, job))

    def op_rollback(self, req):
        app = self.app(req, update=True)
        job = Job("rollback", self.user(req))
        return self.start(app, job, lambda: self.rollback(app, job))

    def verify(self, app, image, digest, version):
        argv = [self.cfg.cosign, "verify", f"{image}@{digest}",
                "--certificate-identity", app.identity(version),
                "--certificate-oidc-issuer", GITHUB_ISSUER, "--output", "json"]
        if self.cfg.trusted_root:
            argv += ["--trusted-root", self.cfg.trusted_root]
        out = self.run(argv, 120)
        try:
            signed = {s["critical"]["image"]["docker-manifest-digest"] for s in json.loads(out)}
        except (ValueError, KeyError, TypeError):
            raise Refused("cosign gave an unreadable answer") from None
        if signed != {digest}:
            raise Refused("the signature is for a different image")

    def pin(self, app, pins):
        lines = [OVERRIDE_MARK, "services:\n"]
        for svc, ref in pins.items():
            lines += [f"  {json.dumps(svc)}:\n", f"    image: {json.dumps(ref)}\n"]
        write_atomic(app.dir / OVERRIDE, "".join(lines), 0o644)

    def running_pins(self, app, containers):
        """References that bring back exactly what runs now, also for local builds."""
        pins = {}
        for svc, image in app.images.items():
            c = containers.get(svc)
            if not c:
                raise Refused(f"service {svc} has no container; start the app by hand once")
            info = json.loads(self.run([self.cfg.docker, "image", "inspect", c["Image"]], 30))[0]
            known = [d for d in info.get("RepoDigests") or []
                     if d.split("@")[0] in (image, image.removeprefix("docker.io/"))]
            if known:
                pins[svc] = f"{image}@{known[0].split('@')[1]}"
            else:
                local = f"tap-deploy-previous/{app.name}-{svc.lower()}:{c['Image'][7:19]}"
                self.run([self.cfg.docker, "image", "tag", c["Image"], local], 30)
                pins[svc] = local
        return pins

    def up(self, app):
        self.compose(app, "up", "-d", "--no-build", "--no-deps", "--pull", "never",
                     *app.images, timeout=300)

    def wait_healthy(self, app, pins):
        deadline, good_since = time.monotonic() + app.health_timeout, None
        why = "not started"
        while time.monotonic() < deadline:
            why = self.unhealthy(app, pins)
            if why is None:
                good_since = good_since or time.monotonic()
                if time.monotonic() - good_since >= 8:
                    return
            else:
                good_since = None
            time.sleep(1)
        raise Refused(f"the new version didn't start properly: {why}")

    def unhealthy(self, app, pins):
        cs = self.containers(app)
        for svc, ref in pins.items():
            c = cs.get(svc)
            if not c:
                return f"{svc} has no container"
            if c["Config"]["Image"] != ref:
                return f"{svc} runs a different image"
            st = c["State"]
            if st["Status"] != "running":
                return f"{svc} is {st['Status']}"
            if c.get("RestartCount"):
                return f"{svc} keeps restarting"
            health = (st.get("Health") or {}).get("Status", "healthy")
            if health != "healthy":
                return f"{svc} is {health}"
        if app.health_url:
            try:
                with _opener.open(app.health_url, timeout=5):
                    pass
            except (OSError, ValueError) as e:
                return f"health address: {e}"
        return None

    def make_backup(self, app, label):
        """Copy the databases while the app is stopped, with their write-ahead logs."""
        if not app.backup:
            return None
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        root = self.cfg.state_dir / "backups" / app.name
        root.mkdir(exist_ok=True, mode=0o700)
        partial = Path(tempfile.mkdtemp(dir=root, prefix=".partial-"))
        try:
            for i, rel in enumerate(app.backup):
                path, st = app_file(app, rel)
                if st is None:
                    raise Refused(f"backup path {rel} doesn't exist")
                for suffix in ("", "-wal", "-shm"):
                    src, st = app_file(app, rel + suffix)
                    if st:
                        copy_file(src, partial / f"{i}{suffix}", st)
            dest = root / f"{stamp}-{label}"
            os.replace(partial, dest)
        except BaseException:
            shutil.rmtree(partial, ignore_errors=True)
            raise
        for old in sorted(p for p in root.iterdir() if p.name[0] != ".")[:-KEEP_BACKUPS]:
            shutil.rmtree(old)
        return dest

    def restore_backup(self, app, backup):
        for i, rel in enumerate(app.backup):
            for suffix in ("", "-wal", "-shm"):
                dst, _ = app_file(app, rel + suffix)
                src = backup / f"{i}{suffix}"
                if src.exists():
                    copy_file(src, dst, os.lstat(src))
                elif dst.exists():
                    dst.unlink()

    def update(self, app, version, job):
        job.step("Looking for the newest release")
        newest = self.newest(app, fresh=True)
        if newest != version:
            raise Refused(f"{version} is not the newest release ({newest} is). Nothing changed.")
        self.check_dir(app)
        state, cs = self.load(app), self.containers(app)
        running = self.current(app, cs, state)
        if parse_version(running) and parse_version(running) >= parse_version(version):
            raise Refused(f"{running} is already running. Nothing changed.")

        pins = {}
        for svc, image in app.images.items():
            tag = app.image_tag.replace("{version}", version)
            digest = Registry(image, self.cfg.docker_config).digest(tag)
            job.step(f"Checking the signature of {svc}")
            try:
                self.verify(app, image, digest, version)
            except Refused as e:
                raise Refused(f"Signature check failed, nothing changed. {e}") from None
            pins[svc] = f"{image}@{digest}"
        for ref in pins.values():
            job.step("Downloading the image")
            self.run([self.cfg.docker, "pull", "-q", ref], 900)

        old = {"version": running, "pins": self.running_pins(app, cs)}
        self.swap(app, job, state, old, {"version": version, "pins": pins}, keep_data=False)

    def rollback(self, app, job):
        state = self.load(app)
        target = state.get("previous")
        if not target:
            raise Refused("there is no earlier version to go back to")
        job.version = target["version"]
        for ref in target["pins"].values():
            if "@" in ref:      # verified when installed; the digest fixes the content
                job.step("Making sure the image is there")
                self.run([self.cfg.docker, "pull", "-q", ref], 900)
        cs = self.containers(app)
        old = {"version": self.current(app, cs, state), "pins": self.running_pins(app, cs)}
        self.swap(app, job, state, old, target, keep_data=True)

    def swap(self, app, job, state, old, new, keep_data):
        """Replace old with new. On any failure bring old back. keep_data: don't put the
        database copy back, because the admin asked for old code with today's data."""
        state = {k: v for k, v in state.items() if k != "pending"}
        self.save(app, state | {"pending": {"old": old, "new": new}})
        override = app.dir / OVERRIDE
        before = override.read_text() if override.exists() else None
        backup = None
        try:
            if app.backup:
                job.step("Stopping the app and copying its database")
                self.compose(app, "stop", *app.images, timeout=180)
                backup = self.make_backup(app, old["version"] or "unknown")
            job.step(f"Starting {new['version']}")
            self.pin(app, new["pins"])
            self.up(app)
            self.wait_healthy(app, new["pins"])
        except Exception as e:  # noqa: BLE001
            if not isinstance(e, Refused):
                LOG.exception("swap failed")
            job.step(f"Failed: {e if isinstance(e, Refused) else 'internal error'}")
            job.step(f"Going back to {old['version']}")
            self.compose(app, "stop", *app.images, timeout=180)
            if backup:
                self.restore_backup(app, backup)
            self.pin(app, old["pins"])
            self.up(app)
            self.wait_healthy(app, old["pins"])
            if before is None and not state.get("current"):
                state = state | {"current": old}
            self.save(app, state)
            raise Refused(f"{old['version']} is running again") from None
        self.save(app, {"current": new, "previous": old})
        job.step(f"{new['version']} is running")

    # -- requests

    OPS = {"status": op_status, "logs": op_logs, "check": op_check,
           "restart": op_restart, "update": op_update, "rollback": op_rollback}

    def handle(self, req):
        op = self.OPS.get(req.get("op")) if isinstance(req, dict) and isinstance(
            req.get("op"), str) else None
        if not op:
            return {"ok": False, "error": "unknown operation"}
        try:
            return {"ok": True} | op(self, req)
        except Refused as e:
            return {"ok": False, "error": str(e)}
        except Exception:  # noqa: BLE001
            LOG.exception("request failed")
            return {"ok": False, "error": "internal error, see journalctl -u tap-deploy-helper"}


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        _pid, uid, _gid = struct.unpack("3i", cred)
        if uid not in (0, self.server.helper.cfg.web_uid):
            LOG.warning("refused connection from uid %s", uid)
            return
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            if len(line) > MAX_REQUEST or not line.endswith(b"\n"):
                return
            req = json.loads(line)
        except (OSError, ValueError, RecursionError):
            return
        try:
            self.wfile.write(json.dumps(self.server.helper.handle(req)).encode() + b"\n")
        except OSError:
            pass


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, helper):
        self.helper = helper
        self.slots = threading.BoundedSemaphore(16)
        path = helper.cfg.socket
        if os.path.lexists(path):
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                raise Refused(f"{path} exists and is not a socket")
            os.unlink(path)
        old = os.umask(0o177)
        try:
            super().__init__(path, Handler)
        finally:
            os.umask(old)
        os.chown(path, 0, helper.cfg.web_uid)
        os.chmod(path, 0o660)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main(argv):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    path = argv[1] if len(argv) > 1 else "/etc/tap-deploy/helper.toml"
    try:
        helper = Helper(Config(path))
        if "--check" in argv[2:]:
            bad = 0
            for app in helper.cfg.apps.values():
                st = helper.status_one(app)
                bad |= bool(st["error"])
                print(f"{app.name}: {st['error'] or 'ok, running ' + str(st['version'])}")
            return bad
        server = Server(helper)
    except (Refused, OSError, tomllib.TOMLDecodeError) as e:
        LOG.error("%s", e)
        return 1
    # Stop taking requests on SIGTERM, but let a running update finish (job threads are joined).
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    LOG.info("listening on %s for %d apps", helper.cfg.socket, len(helper.cfg.apps))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
