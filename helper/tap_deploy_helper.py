#!/usr/bin/env python3
"""tap-deploy helper: the only privileged part of tap-deploy.

Runs as root on the host and listens on a Unix socket. The unprivileged web
container may ask for a handful of fixed operations on apps that root listed in
the config file. No request can carry a command, a path, an image name or a
compose option: apps are looked up by name and everything else comes from the
config. Python standard library only.
"""

import contextlib
import datetime
import json
import logging
import math
import os
import re
import secrets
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
GITHUB_RELEASES_RE = re.compile(r"https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)/releases/?")
WORKFLOW_RE = re.compile(
    r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml")
TAG_TEMPLATE_RE = re.compile(r"[A-Za-z0-9._-]*\{version\}[A-Za-z0-9._-]*")
COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
OVERRIDE_FILES = ("compose.override.yml", "compose.override.yaml",
                  "docker-compose.override.yml", "docker-compose.override.yaml")
OVERRIDE = "compose.override.yml"
OVERRIDE_MARK = "# Written by tap-deploy. Do not edit: the next update replaces this file.\n"
MAX_REQUEST = 4096
# A registry's answers must not fill the helper's memory. Some apps have a tag per commit.
MAX_ANSWER = 1 << 20
MAX_TAGS = 50_000
TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
# SQLite's own files next to a database. A copy without them can be incomplete, and one that
# stays behind would be applied to the wrong database.
SUFFIXES = ("", "-wal", "-shm", "-journal")
SPARE_SPACE = 20 * 10**6     # stays free when the data is copied
MAX_LOG_BYTES = 512 * 1024
MAX_LOG_LINES = 1000
KEEP_UPDATES = 5            # updates whose database copies are kept
KEEP_ROLLBACKS = 2
# Going back with old data takes the current data away from the app. No later change may push
# out that copy, also not on the orders of a page that was taken over. So there is a limit.
KEEP_REPLACED_DAYS, MAX_REPLACED = 30, 6
KEEP_UNDONE = 3             # data replaced by an older copy when a change was undone
CHANGES_PER_HOUR = {"restart": 10, "update": 5, "rollback": 3}
# Compose files may only be the ones we check. A plain text search is enough: the files
# are root's own, so this catches mistakes, not tricks.
PULLS_IN_FILES = re.compile(
    r"""^[^#\n]*?(?<![\w./-])(include|extends)["']?\s*:(?=[\s\[{]|$)""", re.M)
ENV_MOVES_FILES = re.compile(r"^\s*(export\s+)?COMPOSE_(FILE|PATH_SEPARATOR|ENV_FILES)\b", re.M)
READERS = 3                 # requests that may start Docker commands at the same time
READER_WAIT = 30            # seconds
CHECK_CACHE = 60
RECOGNISE = 15              # newest versions of a watched image that are known by digest
CHECK_EVERY = 24 * 3600    # look for new versions by itself
CHECK_RETRY = 3600         # after a failure
WAIT_DAYS = 3               # before an unsigned version may be installed
SEEN_GAP = 36 * 3600        # longest time between two sightings of it; more than CHECK_EVERY
SEEN_HISTORY = 50           # versions whose image is remembered, to notice a replaced one
FILE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*\.ya?ml")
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
        unknown = set(raw) - {"title", "dir", "services", "files", "update", "watch"}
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

        def image_ok(image):
            host = str(image).split("/")[0]
            return (isinstance(image, str) and IMAGE_RE.fullmatch(image)
                    and ("." in host or ":" in host))

        up, watch = raw.get("update"), raw.get("watch")
        self.updatable, self.watched = up is not None, watch is not None
        need(not (up and watch), "use either 'update' or 'watch'")
        self.files = raw.get("files", [])
        need(isinstance(self.files, list) and all(
            isinstance(f, str) and FILE_RE.fullmatch(f) for f in self.files),
            "'files' must list names of compose files in 'dir'")
        need(not (self.files and up), "'files' doesn't work together with 'update'")
        self.below = self.notes = None
        self.unsigned = False

        def hint(cfg):
            if "below" in cfg:
                self.below = parse_version(cfg["below"])
                need(self.below, "'below' must look like 2.0.0")
            self.notes = cfg.get("notes")
            need(self.notes is None or re.fullmatch(r"https://[^\s\"'<>]+", str(self.notes)),
                 "'notes' must be an https:// address")

        if self.watched:
            unknown = set(watch) - {"image", "image_tag", "below", "notes"}
            need(not unknown, f"unknown watch settings {sorted(unknown)}")
            need(image_ok(watch.get("image")), "watch 'image' must be registry/name without a tag")
            self.watch_image = watch["image"]
            self.image_tag = watch.get("image_tag", "{version}")
            need(isinstance(self.image_tag, str) and TAG_TEMPLATE_RE.fullmatch(self.image_tag),
                 "'image_tag' needs exactly one {version}")
            hint(watch)
        if not self.updatable:
            return
        self.unsigned = up.get("unsigned", False)
        need(isinstance(self.unsigned, bool), "'unsigned' must be true or false")
        unknown = set(up) - {"unsigned", "images", "git_tag", "image_tag", "backup",
                             "health_timeout", "health_url", "starting_version"} - (
            {"wait_days", "below", "notes"} if self.unsigned else {"workflow"})
        need(not unknown, f"unknown update settings {sorted(unknown)}, with 'unsigned = "
             f"{str(self.unsigned).lower()}'")
        if self.unsigned:
            hint(up)
            self.wait_days = up.get("wait_days", WAIT_DAYS)
            need(type(self.wait_days) is int and 1 <= self.wait_days <= 30,
                 "'wait_days' must be 1 to 30")
        else:
            self.workflow = up.get("workflow", "")
            need(isinstance(self.workflow, str) and WORKFLOW_RE.fullmatch(self.workflow),
                 "'workflow' must look like owner/repo/.github/workflows/release.yml")
        self.images = up.get("images")
        need(isinstance(self.images, dict) and self.images, "'images' is missing")
        for svc, image in self.images.items():
            need(svc in self.services, f"image for unlisted service {svc!r}")
            need(image_ok(image), f"image {image!r} must be registry/name without a tag")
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
        self.starting_version = up.get("starting_version")
        need(self.starting_version is None or parse_version(self.starting_version),
             "'starting_version' must look like 1.2.3")

    def compose_args(self):
        return [a for f in self.files for a in ("-f", f)]

    @property
    def repo(self):
        """Where the release notes are. For a signed app, also the only accepted signer."""
        if self.unsigned:
            m = GITHUB_RELEASES_RE.fullmatch(self.notes or "")
            return m and m[1]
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
        if type(self.web_uid) is not int or self.web_uid <= 0:      # true is an int, too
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
    if not isinstance(text, str) or not VERSION_RE.fullmatch(text):
        return None
    return tuple(int(x) for x in text.split("."))


def count(n, what):
    return f"{n} {what}{'' if n == 1 else 's'}"


def full_name(image):
    """The image name with its registry, as in the config: postgres is on Docker Hub."""
    first, _, rest = image.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return "docker.io/" + rest if first == "index.docker.io" else image
    return f"docker.io/{image}" if rest else f"docker.io/library/{image}"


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
        """Headers and body, or None and nothing if there is no such thing."""
        for attempt in (1, 2):
            req = urllib.request.Request(f"https://{self.host}{path}", method=method)
            req.add_header("Accept", MANIFEST_TYPES if "/manifests/" in path
                           else "application/json")
            if self.auth:
                req.add_header("Authorization", f"Bearer {self.auth}")
            try:
                with _opener.open(req, timeout=20) as r:
                    body = r.read(MAX_ANSWER + 1)
                    if len(body) > MAX_ANSWER:
                        raise Refused(f"{self.host} sent too much for {self.name}")
                    return r.headers, body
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
            try:
                tags = json.loads(body).get("tags") or []
                found += [t for t in tags if isinstance(t, str) and TAG_RE.fullmatch(t)]
            except (ValueError, TypeError, AttributeError, RecursionError):
                raise Refused(f"{self.host} sent an unreadable list for {self.name}") from None
            if len(found) > MAX_TAGS:
                break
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


def open_dir(app, rel):
    """Open the folder of rel below the app's folder, one step at a time and never through
    a link. The app's container may own these folders and plant links for root to follow."""
    fd = os.open(app.dir, os.O_RDONLY | os.O_DIRECTORY)
    for part in Path(rel).parent.parts:
        try:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError:
            raise Refused(f"backup path {rel}: {part} is not a plain folder") from None
        finally:
            os.close(fd)
        fd = nxt
    return fd


def open_plain(dir_fd, name):
    """Open a plain file for reading, or None if there is none. O_NONBLOCK: a named pipe
    must not hang us. The checks are on the opened file, so swapping it later is useless."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise Refused(f"backup file {name} is not a plain file") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise Refused(f"backup file {name} is not a plain file")
    return fd


def copy_to(fd_in, dir_fd, name):
    """Copy an open file to name in dir_fd through a new file, keeping owner and mode."""
    tmp = f".tap-deploy-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd_in, "rb") as fin, os.fdopen(fd, "wb") as fout:
            shutil.copyfileobj(fin, fout, 1 << 20)
            st = os.fstat(fin.fileno())
            os.fchown(fout.fileno(), st.st_uid, st.st_gid)
            os.fchmod(fout.fileno(), stat.S_IMODE(st.st_mode))
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        os.unlink(tmp, dir_fd=dir_fd)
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
        self.readers = threading.BoundedSemaphore(READERS)
        self.jobs, self.latest, self.failed, self.recent = {}, {}, {}, {}
        self.check_locks = {n: threading.Lock() for n in config.apps}
        for p in [*reversed(config.state_dir.parents), config.state_dir]:
            if not p.exists():          # chmod, since a default ACL can override the mode
                p.mkdir()
                p.chmod(0o700 if p == config.state_dir else 0o755)
        only_root_writes(config.state_dir)
        for sub in ("backups", "cosign", "apps"):
            (config.state_dir / sub).mkdir(exist_ok=True, mode=0o700)

    # -- commands

    def run(self, argv, timeout, cwd="/", check=True, limit=None, files=()):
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
            if argv[1] == "compose" and not self.config_ok(cwd, files):
                # Compose quotes the bad line, which may hold a password.
                raise Refused(f"Compose can't read the files in {cwd}. For the reason, run "
                              "there as root: " + " ".join(["docker compose", *files, "config -q"]))
            LOG.error("%s failed (%s): %s", argv, p.returncode, err)
            raise Refused(f"{Path(argv[0]).name} {argv[1]} failed: {err}")
        return out.decode(errors="replace")

    def config_ok(self, cwd, files=()):
        return subprocess.run([self.cfg.docker, "compose", *files, "config", "-q"], cwd=cwd,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/"},
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=60).returncode == 0

    def compose(self, app, *args, timeout=120, **kw):
        self.check_dir(app)
        files = app.compose_args()
        return self.run([self.cfg.docker, "compose", *files, *args], timeout, cwd=app.dir,
                        files=files, **kw)

    def check_dir(self, app):
        """Whoever can edit the compose file controls the host, so only root may."""
        base = [app.dir / f for f in app.files or COMPOSE_FILES if os.path.lexists(app.dir / f)]
        if not base or app.files and len(base) != len(app.files):
            raise Refused(f"{'a' if app.files else 'no'} compose file "
                          f"{'is missing ' if app.files else ''}in {app.dir}")
        over = [app.dir / f for f in OVERRIDE_FILES
                if not app.files and os.path.lexists(app.dir / f)]
        for f in base + over + [p for p in [app.dir / ".env"] if os.path.lexists(p)]:
            only_root_writes(f)
            text = f.read_text(errors="replace")
            if f.name == ".env":
                # With 'files' the names are given on the command line, which wins over .env.
                moved = {m[2] for m in ENV_MOVES_FILES.finditer(text)}
                if moved - ({"FILE", "PATH_SEPARATOR"} if app.files else set()):
                    raise Refused(f"{f} sets COMPOSE_FILE or similar; tap-deploy needs the "
                                  "standard file names, or 'files' for an app without updates")
            elif m := PULLS_IN_FILES.search(text):
                raise Refused(f"{f} uses '{m[1]}', which tap-deploy doesn't support: it "
                              "couldn't check who may change the other file")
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
            if labels.get("tap-deploy.role") == "helper":
                raise Refused("this is the tap-deploy helper, which can't change itself. "
                              "Update it on the server.")
            svc = labels.get("com.docker.compose.service")
            # An interrupted `up` can leave a second container behind that never ran.
            if svc not in found or c["State"]["Status"] == "running":
                found[svc] = c
        return found

    def current(self, app, containers, state):
        """Running version: from our own record, else image label, else image tag."""
        if app.watched:
            return self.watched_version(app, containers)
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
        return getattr(app, "starting_version", None) or tag

    def watched_version(self, app, containers):
        """The version of the watched image: from its tag, else by comparing its digest with
        those of the newest versions, else from its label, else just the tag. A label can be
        left over from the image that this one was built on."""
        for c in containers.values():
            path, slash, last = c["Config"]["Image"].split("@")[0].rpartition("/")
            name, _, tag = last.partition(":")
            if full_name(path + slash + name) != app.watch_image:
                continue
            pre, post = app.image_tag.split("{version}")
            if tag.startswith(pre) and tag.endswith(post):
                version = tag[len(pre):len(tag) - len(post)]
                if parse_version(version):
                    return version
            known = self.latest.get(app.name, {}).get("digests")
            if known:
                # Fails if the image was replaced by a newer one that isn't running yet.
                out = self.run([self.cfg.docker, "image", "inspect", c["Image"]], 30, check=False)
                refs = [r for i in json.loads(out or "[]") for r in i.get("RepoDigests") or []]
                found = [known[d] for d in (r.rpartition("@")[2] for r in refs) if d in known]
                if found:
                    return max(found, key=parse_version)
            label = (c["Config"].get("Labels") or {}).get("org.opencontainers.image.version")
            version = str(label or "").removeprefix("v")
            return version if parse_version(version) else tag or "latest"
        return None

    @staticmethod
    def newer(version, running, state):
        """Newer than what runs, and not older than anything ever installed here."""
        v, run = parse_version(version), parse_version(running)
        return run is not None and v > run and v >= (parse_version(state.get("highest")) or v)

    # -- read-only operations

    def status_one(self, app):
        job = self.jobs.get(app.name)
        latest = self.latest.get(app.name)
        d = {"name": app.name, "title": app.title, "updatable": app.updatable,
             "services": [], "version": None, "error": None,
             "job": job.public() if job else None,
             "latest": latest and latest["version"], "checked": latest and latest["at"],
             "repo": app.repo if app.updatable else None, "release_tag": None,
             "update_available": False, "previous": None, "interrupted": False,
             "version_unknown": False, "watched": app.watched, "newer_out": False,
             "notes": app.notes, "unsigned": app.unsigned, "waits_until": None,
             "replaced": False, "previous_data": None,
             "previous_copy": None}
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
            if app.watched and latest:
                run = parse_version(d["version"])
                d["version_unknown"] = run is None
                d["newer_out"] = bool(run) and parse_version(latest["version"]) > run
            if app.updatable:
                pending = state.get("pending")
                back_to = pending["old"] if pending else state.get("previous")
                d["previous"] = (back_to or {}).get("version")
                if not pending and (data := self.previous_data(app, state)):
                    d["previous_data"], d["previous_copy"] = data.stat().st_mtime, data.name
                d["interrupted"] = bool(pending) and not (job and job.state == "running")
                d["version_unknown"] = parse_version(d["version"]) is None
                if latest:
                    d["release_tag"] = app.git_tag.replace("{version}", latest["version"])
                    newer = not pending and self.newer(latest["version"], d["version"], state)
                    d["replaced"] = newer and latest.get("replaced", False)
                    if newer and latest.get("ready", 0) > time.time():
                        d["waits_until"] = latest["ready"]
                    else:
                        d["update_available"] = newer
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
        """The answer is kept for a while, also a failure, so that asking often doesn't
        flood the registry."""
        with self.check_locks[app.name]:
            hit, failed = self.latest.get(app.name), self.failed.get(app.name)
            if failed and not fresh and time.time() - failed["at"] < CHECK_CACHE:
                raise Refused(failed["error"])
            if hit and not fresh and time.time() - hit["at"] < CHECK_CACHE:
                return hit["version"]
            self.failed.pop(app.name, None)
            try:
                return self.ask_registry(app)
            except Refused as e:
                self.failed[app.name] = {"error": str(e), "at": time.time()}
                raise

    def ask_registry(self, app):
        common = None
        pre, post = app.image_tag.split("{version}")
        for image in app.images.values() if app.updatable else [app.watch_image]:
            try:
                tags = Registry(image, self.cfg.docker_config).tags()
            except (OSError, ValueError) as e:
                raise Refused(f"can't read the versions of {image}: {e}") from None
            vs = {t[len(pre):len(t) - len(post) or None] for t in tags
                  if t.startswith(pre) and t.endswith(post)}
            vs = {v for v in vs if parse_version(v)
                  and (not app.below or parse_version(v) < app.below)}
            common = vs if common is None else common & vs
        if not common:
            raise Refused("the registry has no release version (like 1.2.3) of this app")
        version = max(common, key=parse_version)
        latest = {"version": version, "at": time.time(),
                  "digests": self.digests(app, common) if app.watched else {}}
        if app.unsigned:
            latest |= self.first_seen(app, version)
        self.latest[app.name] = latest
        return version

    def first_seen(self, app, version):
        """Without a signature, time is the only protection: a hacked release is mostly found
        within days. The wait counts from when this helper first saw exactly these images,
        since a date from the registry or from GitHub is only what the maker's account says.
        It starts again if a tag leads to a different image, and with each newer version, so
        that a quick fix is never skipped in favour of the version that needed it. It also starts
        again after a gap: a version that was hidden meanwhile could not be examined by others,
        and a clock that was wrong shows up as a gap, too."""
        tag = app.image_tag.replace("{version}", version)
        try:
            digests = {svc: Registry(image, self.cfg.docker_config).digest(tag)
                       for svc, image in app.images.items()}
        except (OSError, ValueError) as e:
            raise Refused(f"can't read the images of {version}: {e}") from None
        path, now = self.cfg.state_dir / "apps" / f"{app.name}.seen.json", time.time()
        try:
            seen = json.loads(path.read_text())
            history = {str(v): {"digests": x["digests"], "replaced": bool(x["replaced"])}
                       for v, x in seen["history"].items()}
            known = (seen["version"] == version and seen["digests"] == digests
                     and seen["since"] <= seen["last"] and 0 <= now - seen["last"] <= SEEN_GAP)
            since = seen["since"] if known else now
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            history, since = {}, now
        before = history.pop(version, None)
        replaced = bool(before) and (before["replaced"] or before["digests"] != digests)
        if before and before["digests"] != digests:
            LOG.warning("%s %s now leads to a different image", app.name, version)
        history[version] = {"digests": digests, "replaced": replaced}
        write_atomic(path, json.dumps({
            "version": version, "digests": digests, "since": since, "last": now,
            "history": dict(list(history.items())[-SEEN_HISTORY:])}, indent=1))
        return {"images": digests, "replaced": replaced,
                "ready": since + app.wait_days * 86400}

    def digests(self, app, versions):
        """Which digest is which version, for the newest ones: a container that runs a tag
        such as "latest" is recognised this way."""
        registry, found = Registry(app.watch_image, self.cfg.docker_config), {}
        for v in sorted(versions, key=parse_version)[-RECOGNISE:]:
            try:
                found[registry.digest(app.image_tag.replace("{version}", v))] = v
            except (Refused, OSError, ValueError) as e:
                LOG.warning("no digest of %s %s: %s", app.name, v, e)
        return found

    def op_check(self, req):
        app = self.app(req)
        if not (app.updatable or app.watched):
            raise Refused("checking for updates is not set up for this app")
        return {"latest": self.newest(app)}

    def check_daily(self):
        """Fill in the newest versions, so that the page shows them without being asked."""
        while True:
            wait = CHECK_EVERY
            for app in self.cfg.apps.values():
                if not (app.updatable or app.watched):
                    continue
                try:
                    self.newest(app, fresh=True)
                except Refused as e:
                    wait = CHECK_RETRY
                    LOG.warning("check of %s: %s", app.name, e)
                except Exception:  # noqa: BLE001
                    wait = CHECK_RETRY
                    LOG.exception("check of %s failed", app.name)
            time.sleep(wait)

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
        """Run a change in the background. The hourly limit holds even if the web page is
        taken over, since the web page's own checks would be gone then."""
        if not self.lock.acquire(blocking=False):
            raise Refused("another change is still running")
        now, key = time.monotonic(), (app.name, job.action)
        recent = [t for t in self.recent.get(key, []) if now - t < 3600]
        if len(recent) >= CHANGES_PER_HOUR[job.action]:
            self.lock.release()
            raise Refused(f"too many changes of this kind ({job.action}) in the last hour")
        self.recent[key] = [*recent, now]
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
                job.step("internal error, see the helper's log")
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
        if app.updatable and self.load(app).get("pending"):
            raise Refused("the last change was interrupted; go back first")
        self.containers(app)            # refuses the helper itself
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
        copy, version = req.get("data"), req.get("version")
        if (not isinstance(copy, str | None) or not isinstance(version, str | None)
                or copy is not None and version is None):
            raise Refused("bad request")
        job = Job("rollback", self.user(req))
        return self.start(app, job, lambda: self.rollback(app, job, copy, version))

    def previous_data(self, app, state):
        """The copy of the data that was made when the previous version was stopped. The files
        in it are numbered, so it only fits as long as the config names the same ones."""
        previous = state.get("previous") or {}
        if not previous.get("data") or previous.get("files") != app.backup:
            return None
        path = Path(previous["data"])
        return path if path.is_dir() else None

    def verify(self, app, image, digest, version):
        argv = [self.cfg.cosign, "verify", f"{image}@{digest}",
                "--certificate-identity", app.identity(version),
                "--certificate-oidc-issuer", GITHUB_ISSUER,
                # The identity names the workflow file. These name who ran it, and why.
                "--certificate-github-workflow-repository", app.repo,
                "--certificate-github-workflow-trigger", "push",
                "--output", "json"]
        if self.cfg.trusted_root:
            argv += ["--trusted-root", self.cfg.trusted_root]
        out = self.run(argv, 120)
        try:
            answer = json.loads(out)
            signed = {s["critical"]["image"]["docker-manifest-digest"] for s in answer}
            names = {(s.get("optional") or {}).get("image", image) for s in answer}
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Refused("cosign gave an unreadable answer") from None
        # The name in "docker-reference" is no proof: cosign fills in the one that we asked for.
        # The annotation is part of what was signed, but only if the maker's workflow adds it.
        if signed != {digest} or names != {image}:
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
                local = f"tap-deploy-previous/{app.name}-{svc.lower()}:{c['Image'].split(':')[-1]}"
                self.run([self.cfg.docker, "image", "tag", c["Image"], local], 30)
                pins[svc] = local
        return pins

    def up(self, app):
        """Start all listed services, the same ones that a change stops. One `up` keeps their
        order; `start` would run old containers on restored data."""
        self.compose(app, "up", "-d", "--no-build", "--no-deps", "--pull", "never",
                     *app.services, timeout=300)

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

    def check_others(self, app, cs):
        """A service that a change doesn't replace, but that is broken already, would make both
        the change and its undoing fail. So find out before anything is stopped."""
        for svc in app.services:
            if svc in app.images:
                continue
            st = cs[svc]["State"] if svc in cs else {"Status": "missing"}
            health = (st.get("Health") or {}).get("Status", "healthy")
            if st["Status"] != "running" or health != "healthy":
                state = health if st["Status"] == "running" else st["Status"]
                raise Refused(f"{svc} is {state}. Repair it on the server first. Nothing changed.")

    def unhealthy(self, app, pins):
        cs = self.containers(app)
        for svc in app.services:
            c, ref = cs.get(svc), pins.get(svc)
            if not c:
                return f"{svc} has no container"
            if ref and c["Config"]["Image"] != ref:
                return f"{svc} runs a different image"
            st = c["State"]
            if st["Status"] != "running":
                return f"{svc} is {st['Status']}"
            if ref and c.get("RestartCount"):       # others may have old restarts to their name
                return f"{svc} keeps restarting"
            health = (st.get("Health") or {}).get("Status", "healthy")
            if health != "healthy":
                return f"{svc} is {health}"
        if app.health_url:
            try:
                with _opener.open(app.health_url, timeout=5):
                    pass
            except urllib.error.HTTPError as e:
                if e.code >= 400:       # a redirect, such as to a login page, is an answer
                    return f"health address: {e}"
            except (OSError, ValueError) as e:
                return f"health address: {e}"
        return None

    def check_space(self, app, data):
        """A full disk in the middle would leave the app stopped. In the worst case a change
        copies the current data, puts other data in its place, and then undoes all that."""
        now = [0]
        for rel in app.backup:
            folder, name = open_dir(app, rel), Path(rel).name
            try:
                for suffix in SUFFIXES:
                    with contextlib.suppress(FileNotFoundError):
                        now.append(os.stat(name + suffix, dir_fd=folder,
                                           follow_symlinks=False).st_size)
            finally:
                os.close(folder)
        other = sum(p.stat().st_size for p in data.iterdir()) if data else 0
        need = 3 * max(sum(now), other) + SPARE_SPACE
        for place in (app.dir, self.cfg.state_dir):
            if shutil.disk_usage(place).free < need:
                raise Refused("not enough free disk space for the copies of the data, "
                              f"{math.ceil(need / 1e6)} MB are needed. Nothing changed.")

    def make_backup(self, app, kind, label):
        """Copy the databases while the app is stopped, with their logs."""
        root = self.cfg.state_dir / "backups" / app.name / kind / label
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        partial = Path(tempfile.mkdtemp(dir=root, prefix=".partial-"))
        try:
            out = os.open(partial, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for i, rel in enumerate(app.backup):
                    folder, name = open_dir(app, rel), Path(rel).name
                    try:
                        for suffix in SUFFIXES:
                            fd = open_plain(folder, name + suffix)
                            if fd is not None:
                                copy_to(fd, out, f"{i}{suffix}")
                            elif not suffix:
                                raise Refused(f"backup path {rel} doesn't exist")
                    finally:
                        os.close(folder)
            finally:
                os.close(out)
            dest = root / datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            os.replace(partial, dest)
            return dest
        except BaseException:
            shutil.rmtree(partial, ignore_errors=True)
            raise

    def replaced(self, app, old=False):
        """Copies of data that made room for older data: the recent ones, or the old ones."""
        limit = time.time() - KEEP_REPLACED_DAYS * 86400
        found = (self.cfg.state_dir / "backups" / app.name / "replaced").glob("*/[0-9]*")
        return [p for p in found if (p.stat().st_mtime < limit) == old]

    def prune_backups(self, app):
        """Per update (old-to-new) keep the first and the last copy, so that switching back
        and forth can't push out the copy from before the update. Rollbacks are apart."""
        root = self.cfg.state_dir / "backups" / app.name
        needed = self.previous_data(app, self.load(app))        # for going back with it

        for p in self.replaced(app, old=True):
            if p != needed:
                shutil.rmtree(p)

        def copies(folder):
            return sorted(p for p in folder.iterdir() if p.name[0] != ".")
        for kind, keep in (("update", KEEP_UPDATES), ("rollback", KEEP_ROLLBACKS),
                           ("undone", KEEP_UNDONE)):
            if not (root / kind).is_dir():
                continue
            changes = []
            for change in (root / kind).iterdir():
                found = copies(change)
                for p in found[1:-1]:
                    if p != needed:
                        shutil.rmtree(p)
                if found:
                    changes.append((found[0].name, change))
                else:
                    shutil.rmtree(change)
            for _, change in sorted(changes)[:-keep]:
                if not needed or needed.parent != change:
                    shutil.rmtree(change)

    def restore_backup(self, app, backup):
        src = os.open(backup, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i, rel in enumerate(app.backup):
                folder, name = open_dir(app, rel), Path(rel).name
                try:
                    for suffix in SUFFIXES:
                        fd = open_plain(src, f"{i}{suffix}")
                        if fd is not None:
                            copy_to(fd, folder, name + suffix)
                        elif suffix:
                            try:
                                os.unlink(name + suffix, dir_fd=folder)
                            except FileNotFoundError:
                                pass
                finally:
                    os.close(folder)
        finally:
            os.close(src)

    def update(self, app, version, job):
        job.step("Looking for the newest release")
        newest = self.newest(app, fresh=True)
        if newest != version:
            raise Refused(f"{version} is not the newest release ({newest} is). Nothing changed.")
        self.check_dir(app)
        state, cs = self.load(app), self.containers(app)
        if state.get("pending"):
            raise Refused("the last change was interrupted; go back first. Nothing changed.")
        self.check_others(app, cs)
        running = self.current(app, cs, state)
        if parse_version(running) is None:
            raise Refused("can't tell which version is running, so this could be an older one. "
                          "Set starting_version in the helper config. Nothing changed.")
        if not self.newer(version, running, state):
            raise Refused(f"{version} is not newer than what runs or ran here ({running}, "
                          f"highest {state.get('highest', running)}). Nothing changed.")

        pins = {}
        if app.unsigned:
            latest = self.latest[app.name]
            if latest["version"] != version:
                raise Refused("a newer version came out just now. Nothing changed.")
            left = latest["ready"] - time.time()
            if left > 0:
                left = (count(math.ceil(left / 3600), "hour") if left >= 3600
                        else count(math.ceil(left / 60), "minute"))
                raise Refused(f"{version} is not signed, so it has to wait "
                              f"{count(app.wait_days, 'day')} after it was first seen here. "
                              f"{left} left. Nothing changed.")
            job.step("Not signed by its maker: taking the image that was first seen "
                     f"at least {count(app.wait_days, 'day')} ago")
            pins = {svc: f"{image}@{latest['images'][svc]}" for svc, image in app.images.items()}
        else:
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
        self.swap(app, job, state, old, {"version": version, "pins": pins})

    def rollback(self, app, job, copy=None, version=None):
        """Go back to the previous version, and with copy also to that copy of its data."""
        state = self.load(app)
        if state.get("pending"):
            if version is not None:     # the page didn't say that this undoes a change
                raise Refused("the last change was interrupted. Open the app's page again. "
                              "Nothing changed.")
            job.version = state["pending"]["old"]["version"]
            self.bring_back(app, job, state)
            return
        target = state.get("previous")
        if not target:
            raise Refused("there is no earlier version to go back to")
        if version is not None and version != target["version"]:    # a page from before
            raise Refused(f"the earlier version is {target['version']} now. Nothing changed.")
        data = self.previous_data(app, state) if copy is not None else None
        if copy is not None and (not data or data.name != copy):
            raise Refused("that copy of the data is not the one to go back to any more. Open "
                          "the app's page again. Nothing changed.")
        if data and len(self.replaced(app)) >= MAX_REPLACED:
            raise Refused(f"the data was already replaced {MAX_REPLACED} times in the last "
                          f"{KEEP_REPLACED_DAYS} days. Remove copies you don't need from "
                          f"backups/{app.name}/replaced on the server. Nothing changed.")
        job.version = target["version"]
        self.check_others(app, self.containers(app))
        for ref in target["pins"].values():
            if "@" in ref:      # checked when installed; the digest fixes the content
                job.step("Making sure the image is there")
                self.run([self.cfg.docker, "pull", "-q", ref], 900)
        cs = self.containers(app)
        old = {"version": self.current(app, cs, state), "pins": self.running_pins(app, cs)}
        self.swap(app, job, state, old, {k: target[k] for k in ("version", "pins")}, data)

    def swap(self, app, job, state, old, new, data=None):
        """Replace old with new, and bring old back if anything fails. The plan is on disk
        before each step, so that recover() can finish or undo it after a crash. With data,
        that copy replaces the current data, which is copied first like in every change."""
        plan = {"action": job.action, "old": old, "new": new, "phase": "preparing",
                "backup": None, "files": app.backup}
        if app.backup:
            self.check_space(app, data)
        state["pending"] = plan
        self.save(app, state)
        try:
            if app.backup:
                job.step("Stopping the app and copying its database")
                self.compose(app, "stop", *app.services, timeout=180)
                plan["backup"] = str(self.make_backup(
                    app, "replaced" if data else job.action,
                    f"{old['version'] or 'unknown'}-to-{new['version']}"))
            if data:
                self.save(app, state)   # from here on, undoing needs the copy just made
                job.step(f"Putting back the data from when {new['version']} ran")
                self.restore_backup(app, data)
            plan["phase"] = "starting"
            self.save(app, state)
            job.step(f"Starting {new['version']}")
            self.pin(app, new["pins"])
            self.up(app)
            self.wait_healthy(app, new["pins"])
        except Exception as e:  # noqa: BLE001
            if not isinstance(e, Refused):
                LOG.exception("swap failed")
            job.step(f"Failed: {e if isinstance(e, Refused) else 'internal error'}")
            self.bring_back(app, job, state)
            raise Refused("The change was undone") from None
        self.commit(app, job, state)

    def commit(self, app, job, state):
        plan = state.pop("pending")
        state["current"], state["previous"] = plan["new"], plan["old"]
        if plan["backup"] and plan.get("files"):    # before 1.2.0 there were no files here
            state["previous"] = plan["old"] | {"data": plan["backup"], "files": plan["files"]}
        known = [v for v in (state.get("highest"), plan["old"]["version"], plan["new"]["version"])
                 if parse_version(v)]
        state["highest"] = max(known, key=parse_version)
        self.save(app, state)
        self.prune_backups(app)
        job.step(f"{plan['new']['version']} is running")

    def bring_back(self, app, job, state):
        """Undo a change that is still pending. If this fails too, it stays pending."""
        plan = state["pending"]
        old = plan["old"]
        if plan["backup"] and plan.get("files", app.backup) != app.backup:
            raise Refused("the backup list in the helper config changed during an unfinished "
                          f"change. Set it back to {json.dumps(plan['files'])} and restart the "
                          "helper; change it after that. No data was touched.")
        plan["phase"], backup = "undoing", plan["backup"]
        self.save(app, state)
        job.step(f"Going back to {old['version']}")
        self.compose(app, "stop", *app.services, timeout=180)
        if backup:
            try:
                kept = self.make_backup(
                    app, "undone", f"{old['version'] or 'unknown'}-to-{plan['new']['version']}")
                job.step(f"Kept the data as it was until now in {kept}")
            except Refused as e:        # the failed version removed or replaced the file
                job.step(f"No copy of the data as it was until now: {e}")
            self.restore_backup(app, Path(backup))
            plan["backup"] = None       # never restore it again over newer data
            self.save(app, state)
        self.pin(app, old["pins"])
        self.up(app)
        self.wait_healthy(app, old["pins"])
        del state["pending"]
        state["current"] = old
        self.save(app, state)
        if backup:                      # the same data is live again
            shutil.rmtree(backup, ignore_errors=True)
            self.prune_backups(app)
        job.step(f"{old['version']} is running again")

    def recover(self):
        """After a crash or power cut: if the new version may have been in use, start it and
        keep it if it is healthy, so that no new data is lost. Otherwise bring the old one back."""
        for partial in (self.cfg.state_dir / "backups").glob("*/*/*/.partial-*"):
            shutil.rmtree(partial, ignore_errors=True)
        for app in self.cfg.apps.values():
            if not app.updatable:
                continue
            job = Job("recovery", "tap-deploy")
            try:
                state = self.load(app)
                plan = state.get("pending")
                if not plan:
                    continue
                self.jobs[app.name], job.version = job, plan["new"]["version"]
                job.step(f"The {plan['action']} to {job.version} was interrupted")
                try:
                    if plan["phase"] != "starting":
                        raise Refused("The new version was not in use yet")
                    job.step(f"Starting {job.version}")
                    self.pin(app, plan["new"]["pins"])
                    self.up(app)
                    self.wait_healthy(app, plan["new"]["pins"])
                except Refused as e:
                    job.step(str(e))
                    self.bring_back(app, job, state)
                else:
                    self.commit(app, job, state)
                job.state = "done"
            except Exception as e:  # noqa: BLE001
                LOG.exception("recovery of %s failed", app.name)
                self.jobs[app.name] = job
                job.step(str(e) if isinstance(e, Refused)
                         else "internal error, see the helper's log")
                job.state = "failed"
            finally:
                job.finished = time.time()

    def start_recovery(self):
        self.lock.acquire()             # no other change before this is done

        def body():
            try:
                self.recover()
            finally:
                self.lock.release()
        threading.Thread(target=body).start()

    # -- requests

    OPS = {"status": op_status, "logs": op_logs, "check": op_check,
           "restart": op_restart, "update": op_update, "rollback": op_rollback}

    def handle(self, req):
        op = self.OPS.get(req.get("op")) if isinstance(req, dict) and isinstance(
            req.get("op"), str) else None
        if not op:
            return {"ok": False, "error": "unknown operation"}
        try:
            if req["op"] == "check":        # asks the registry, starts no processes
                return {"ok": True} | op(self, req)
            # Many requests at once must not take the processes and memory that a running
            # change needs. The change itself runs in its own thread and never waits here.
            if not self.readers.acquire(timeout=READER_WAIT):
                raise Refused("too many requests at the moment")
            try:
                return {"ok": True} | op(self, req)
            finally:
                self.readers.release()
        except Refused as e:
            return {"ok": False, "error": str(e)}
        except Exception:  # noqa: BLE001
            LOG.exception("request failed")
            return {"ok": False, "error": "internal error, see the helper's log"}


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
        folder = Path(path).parent
        if folder == Path("/run/tap-deploy"):       # a new volume belongs to root alone
            os.chown(folder, 0, helper.cfg.web_uid)
            os.chmod(folder, 0o750)         # noqa: S103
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
    helper.start_recovery()
    threading.Thread(target=helper.check_daily, daemon=True).start()
    LOG.info("listening on %s for %d apps", helper.cfg.socket, len(helper.cfg.apps))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
