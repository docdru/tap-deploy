"""Helper rules that need no Docker. Paths live under /root: only root may own them."""
import http.server
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path

import pytest
import tap_deploy_helper as h

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="needs root, like the helper")
IMAGE = "registry.example.org/alice/notes"
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


@pytest.fixture
def box():
    d = Path(tempfile.mkdtemp(dir="/root", prefix="tap-deploy-test-"))
    yield d
    shutil.rmtree(d)


def config(box, extra="", update=True, **over):
    (box / "app/data").mkdir(parents=True, exist_ok=True)
    (box / "app/compose.yml").write_text("services: {web: {image: x}}\n")
    up = f'''[apps.notes.update]
workflow = "{over.get('workflow', 'alice/notes/.github/workflows/release.yml')}"
images = {{ web = "{over.get('image', IMAGE)}" }}
backup = ["{over.get('backup', 'data/app.db')}"]
{extra}''' if update else extra
    f = box / "helper.toml"
    f.write_text(f'''[helper]
web_uid = 8010
socket = "{box}/s.sock"
state_dir = "{box}/state"
[apps.{over.get('name', 'notes')}]
dir = "{over.get('dir', box / 'app')}"
services = ["web"]
{up}''')
    return f


@pytest.fixture
def helper(box):
    return h.Helper(h.Config(config(box)))


@pytest.mark.parametrize("over", [
    {"workflow": "alice/notes/release.yml"},
    {"workflow": "alice/.*/.github/workflows/release.yml"},
    {"image": "registry.example.org/alice/notes:latest"},
    {"image": "alice/notes"},
    {"image": "--privileged"},
    {"backup": "../other/app.db"},
    {"backup": "/etc/shadow"},
    {"dir": "relative/app"},
])
def test_bad_config_is_refused(box, over):
    with pytest.raises(h.Refused):
        h.Config(config(box, **over))


def test_config_others_can_write_is_refused(box):
    f = config(box)
    f.chmod(0o666)
    with pytest.raises(h.Refused, match="writable"):
        h.Config(f)


def test_compose_file_of_another_user_is_refused(box, helper):
    os.chown(box / "app/compose.yml", 1000, 1000)
    with pytest.raises(h.Refused, match="not owned by root"):
        helper.check_dir(helper.cfg.apps["notes"])


def test_foreign_override_is_never_replaced(box, helper):
    (box / "app/compose.override.yml").write_text("services: {}\n")
    with pytest.raises(h.Refused, match="not from tap-deploy"):
        helper.check_dir(helper.cfg.apps["notes"])


@pytest.mark.parametrize("req", [
    None, [], {}, {"op": "exec"}, {"op": ["status"]}, {"op": "__class__"},
    {"op": "logs", "app": "other"}, {"op": "logs", "app": ["notes"]},
    {"op": "logs", "app": "../notes"},
    {"op": "logs", "app": "notes", "service": "--follow"},
    {"op": "logs", "app": "notes", "lines": "5"}, {"op": "logs", "app": "notes", "lines": True},
    {"op": "logs", "app": "notes", "lines": 10**9},
    {"op": "update", "app": "notes", "version": "latest"},
    {"op": "update", "app": "notes", "version": "1.2.3\n"},
    {"op": "update", "app": "notes", "version": "1.2.3 --x"},
    {"op": "update", "app": "notes", "version": ["1.2.3"]},
])
def test_bad_requests_run_nothing(helper, monkeypatch, req):
    monkeypatch.setattr(helper, "run", lambda *a, **k: pytest.fail("ran a command"))
    assert helper.handle(req)["ok"] is False
    assert not helper.jobs


def test_restart_only_app_has_no_update(box):
    helper = h.Helper(h.Config(config(box, update=False)))
    for op in ("check", "update", "rollback"):
        answer = helper.handle({"op": op, "app": "notes", "version": "1.2.3"})
        assert "not set up" in answer["error"]


class FakeRegistry:
    tag_list, digests = [], {}

    def __init__(self, image, docker_config=None):
        assert image == IMAGE

    def tags(self):
        return self.tag_list

    def digest(self, tag):
        return self.digests[tag]


@pytest.fixture
def registry(monkeypatch):
    monkeypatch.setattr(h, "Registry", FakeRegistry)
    FakeRegistry.tag_list = ["latest", "1.9.0", "1.10.0", "2.0.0-rc1", "9", "v3.0.0", "01.2.3"]
    FakeRegistry.digests = {"1.10.0": D1}


def test_newest_is_numeric_and_stable_only(helper, registry):
    assert helper.newest(helper.cfg.apps["notes"]) == "1.10.0"


def swap_calls(helper, monkeypatch, running="1.9.0"):
    calls = []
    monkeypatch.setattr(helper, "containers", lambda app, **k: {})
    monkeypatch.setattr(helper, "current", lambda *a: running)
    monkeypatch.setattr(helper, "running_pins", lambda *a: {"web": f"{IMAGE}@{D2}"})
    monkeypatch.setattr(helper, "swap", lambda *a, **k: calls.append(a[4]))
    return calls


def test_update_checks_identity_of_exactly_this_tag(helper, registry, monkeypatch):
    calls, cmds = swap_calls(helper, monkeypatch), []

    def run(argv, *a, **k):
        cmds.append([str(x) for x in argv])
        return f'[{{"critical":{{"image":{{"docker-manifest-digest":"{D1}"}}}}}}]'
    monkeypatch.setattr(helper, "run", run)
    app = helper.cfg.apps["notes"]
    helper.update(app, "1.10.0", h.Job("update", "alice"))
    assert cmds[0][1:3] == ["verify", f"{IMAGE}@{D1}"]
    assert ("https://github.com/alice/notes/.github/workflows/release.yml"
            "@refs/tags/v1.10.0") in cmds[0]
    for flag, value in (("repository", "alice/notes"), ("trigger", "push")):
        assert cmds[0][cmds[0].index(f"--certificate-github-workflow-{flag}") + 1] == value
    assert cmds[1][1:] == ["pull", "-q", f"{IMAGE}@{D1}"]
    assert calls[0]["pins"] == {"web": f"{IMAGE}@{D1}"}


@pytest.mark.parametrize("answer", ["", "{}", "[]", '[{"critical":{"image":{'
                                    f'"docker-manifest-digest":"{D2}"}}}}}}]'])
def test_wrong_signature_answer_changes_nothing(helper, registry, monkeypatch, answer):
    calls, cmds = swap_calls(helper, monkeypatch), []
    monkeypatch.setattr(helper, "run", lambda argv, *a, **k: cmds.append(argv) or answer)
    with pytest.raises(h.Refused, match="Signature check failed"):
        helper.update(helper.cfg.apps["notes"], "1.10.0", h.Job("update", "alice"))
    assert not calls and len(cmds) == 1


@pytest.mark.parametrize("version,running", [("1.9.0", "1.8.0"), ("1.10.0", "1.10.0"),
                                             ("1.10.0", "1.11.0"), ("1.10.0", "latest"),
                                             ("1.10.0", None)])
def test_no_old_or_same_version(helper, registry, monkeypatch, version, running):
    calls = swap_calls(helper, monkeypatch, running)
    monkeypatch.setattr(helper, "run", lambda *a, **k: pytest.fail("ran a command"))
    with pytest.raises(h.Refused, match="Nothing changed"):
        helper.update(helper.cfg.apps["notes"], version, h.Job("update", "alice"))
    assert not calls


def test_backup_round_trip_and_owner(box, helper):
    app, db = helper.cfg.apps["notes"], box / "app/data/app.db"
    db.write_text("old")
    Path(f"{db}-wal").write_text("wal")
    os.chown(db, 1234, 1234)
    b = helper.make_backup(app, "update", "1.0.0-to-1.1.0")
    db.write_text("new")
    Path(f"{db}-wal").unlink()
    Path(f"{db}-shm").write_text("new shm")
    helper.restore_backup(app, b)
    assert db.read_text() == "old" and db.stat().st_uid == 1234
    assert Path(f"{db}-wal").read_text() == "wal" and not Path(f"{db}-shm").exists()


@pytest.mark.parametrize("trap", ["file", "folder", "hardlink", "wal", "pipe"])
def test_backup_never_follows_links_out(box, helper, trap):
    """A compromised app owns its data folder and may plant links for root to follow."""
    app, data = helper.cfg.apps["notes"], box / "app/data"
    secret = box / "secret"
    secret.write_text("root only")
    if trap == "file":
        (data / "app.db").symlink_to(secret)
    elif trap == "hardlink":
        os.link(secret, data / "app.db")
    elif trap == "pipe":
        os.mkfifo(data / "app.db")
    elif trap == "wal":
        (data / "app.db").write_text("x")
        (data / "app.db-wal").symlink_to(secret)
    else:
        data.rmdir()
        (box / "elsewhere").mkdir()
        (box / "elsewhere/app.db").write_text("x")
        data.symlink_to(box / "elsewhere")
    with pytest.raises(h.Refused):
        helper.make_backup(app, "update", "1.0.0-to-1.1.0")
    assert not [p for p in (helper.cfg.state_dir / "backups").rglob("*") if p.is_file()]


def test_registry_login_only_at_the_registry():
    r = h.Registry("ghcr.io/alice/notes")
    r.basic = "c2VjcmV0"
    for realm in ("https://evil.example.org/token", "http://ghcr.io/token",
                  "https://ghcr.io@evil.example.org/token"):
        with pytest.raises(h.Refused):
            r._token(f'Bearer realm="{realm}",service="ghcr.io"')


@pytest.mark.parametrize("name,text", [
    ("compose.yml", "include:\n  - other.yml\n"),
    ("compose.yml", "{include: [other.yml], services: {}}\n"),
    ("compose.yml", "services:\n  web:\n    extends:\n      file: other.yml\n"),
    ("compose.yml", 'services: {web: {"extends":{"file": "other.yml"}}}\n'),
    (".env", "A=1\nCOMPOSE_FILE=other.yml\n"), (".env", " export COMPOSE_FILE=other.yml\n"),
])
def test_files_that_pull_in_others_are_refused(box, helper, name, text):
    (box / "app" / name).write_text(text)
    with pytest.raises(h.Refused, match="COMPOSE_FILE|doesn't support"):
        helper.check_dir(helper.cfg.apps["notes"])


def test_harmless_compose_text_is_fine(box, helper):
    (box / "app/compose.yml").write_text(
        "# include: nothing\nservices:\n  web:\n    image: x\n"
        "    volumes: ['./include:/usr/include', 'include:/x']\n")
    (box / "app/.env").write_text("COMPOSE_PROJECT_NAME=x\n#COMPOSE_FILE=y\n")
    helper.check_dir(helper.cfg.apps["notes"])


def test_bad_env_line_stays_private(box, tmp_path, caplog):
    """Compose quotes the broken line. It must reach neither the page nor the journal."""
    fake = box / "docker"
    fake.write_text("#!/bin/sh\necho 'line 1: unexpected PASS=hunter2' >&2\nexit 1\n")
    fake.chmod(0o755)
    f = config(box)
    f.write_text(f.read_text().replace("[helper]", f'[helper]\ndocker = "{fake}"'))
    answer = h.Helper(h.Config(f)).handle({"op": "status"})
    assert "can't read" in answer["apps"][0]["error"]
    assert "hunter2" not in str(answer) + caplog.text


def test_service_named_config_keeps_env_lines_private(box):
    fake = box / "docker"
    fake.write_text("#!/bin/sh\necho 'line 1: unexpected PASS=hunter2' >&2\nexit 1\n")
    fake.chmod(0o755)
    f = config(box, update=False)
    f.write_text(f.read_text().replace("[helper]", f'[helper]\ndocker = "{fake}"')
                 .replace('["web"]', '["config"]'))
    helper = h.Helper(h.Config(f))
    for op in ("status", "logs"):
        assert "hunter2" not in str(helper.handle({"op": op, "app": "notes"}))


class Crash(BaseException):
    """The helper dies: nothing after this point runs."""


class Sim:
    """An app whose containers run whatever the pin file says; no Docker needed."""

    def __init__(self, box, services=("web",), backup=True):
        self.box, self.db = box, box / "app/data/app.db"
        self.services, self.backup = list(services), backup
        self.image, self.on, self.sick, self.crash = f"{IMAGE}:1.0.0", set(services), set(), None
        self.helper = self.new_helper()
        self.db.write_text("data 1.0.0")

    def new_helper(self):
        helper = h.Helper(h.Config(config(self.box)))
        self.app = helper.cfg.apps["notes"]
        self.app.health_timeout, self.app.services = 0.3, self.services
        self.app.backup = self.app.backup if self.backup else []
        helper.compose = self.compose
        helper.containers = self.containers
        helper.running_pins = lambda app, cs: {"web": self.image}
        helper.wait_healthy = self.wait_healthy
        helper.run = lambda *a, **k: ""
        return helper

    def containers(self, app):
        return {s: {"Image": "sha256:" + "a" * 64,
                    "Config": {"Image": self.image if s == "web" else "db:1"},
                    "State": {"Status": "running" if s in self.on else "exited"}}
                for s in self.services}

    def compose(self, app, verb, *args, **kw):
        if self.crash == verb:
            raise Crash
        named = {a for a in args if a in self.services}
        if verb == "stop":
            self.on -= named
        elif verb == "up":
            self.on |= named
            text = (self.box / "app/compose.override.yml").read_text()
            self.image = text.split('image: "')[1].split('"')[0]

    def wait_healthy(self, app, pins):
        if self.crash == "wait":
            raise Crash
        why = "sick" if self.version in self.sick else self.helper.unhealthy(app, pins)
        if why:
            raise h.Refused(why)

    @property
    def version(self):
        return self.image.split(":")[-1]

    def change(self, action, version=None):
        job = h.Job(action, "alice", version)
        if action == "rollback":
            self.helper.rollback(self.app, job)
        else:
            state = self.helper.load(self.app)
            old = {"version": self.version, "pins": {"web": self.image}}
            self.helper.swap(self.app, job, state, old,
                             {"version": version, "pins": {"web": f"{IMAGE}:{version}"}})

    def crash_at(self, where, action, version=None):
        self.crash = where
        with pytest.raises(Crash):
            self.change(action, version)
        self.crash = None
        self.helper = self.new_helper()

    def state(self):
        return self.helper.load(self.app)


@pytest.fixture
def sim(box):
    return Sim(box)


def test_crash_after_start_keeps_a_healthy_new_version(sim):
    sim.change("update", "1.1.0")
    sim.crash_at("wait", "update", "1.2.0")
    sim.db.write_text("written by 1.2.0")
    sim.helper.recover()
    assert sim.version == "1.2.0" and sim.db.read_text() == "written by 1.2.0"
    assert "pending" not in sim.state() and sim.state()["highest"] == "1.2.0"
    sim.change("rollback")
    assert sim.version == "1.1.0"           # not 1.0.0


def test_crash_after_start_undoes_a_sick_version_with_its_data(sim):
    sim.crash_at("wait", "update", "1.1.0")
    sim.db.write_text("broken by 1.1.0")
    sim.sick = {"1.1.0"}
    sim.helper.recover()
    assert sim.version == "1.0.0" and sim.on and sim.db.read_text() == "data 1.0.0"
    assert sim.helper.jobs["notes"].state == "done" and "pending" not in sim.state()


@pytest.mark.parametrize("backup", [True, False])
def test_undo_starts_every_service_again(box, backup):
    sim = Sim(box, ("web", "database"), backup)
    sim.sick = {"1.1.0"}
    with pytest.raises(h.Refused, match="undone"):
        sim.change("update", "1.1.0")
    assert sim.on == {"web", "database"} and sim.version == "1.0.0"


def test_change_is_refused_if_another_service_is_already_broken(box, monkeypatch):
    sim = Sim(box, ("web", "database"))
    sim.change("update", "1.1.0")
    sim.on = {"web"}
    stopped = []
    monkeypatch.setattr(sim.helper, "compose", lambda *a, **k: stopped.append(a))
    monkeypatch.setattr(sim.helper, "newest", lambda *a, **k: "1.2.0")
    with pytest.raises(h.Refused, match="database is exited.*Nothing changed"):
        sim.helper.update(sim.app, "1.2.0", h.Job("update", "alice"))
    with pytest.raises(h.Refused, match="database is exited.*Nothing changed"):
        sim.helper.rollback(sim.app, h.Job("rollback", "alice"))
    assert not stopped and "pending" not in sim.state()


def test_recovery_starts_the_new_version_before_judging_it(sim):
    sim.crash_at("wait", "update", "1.1.0")
    sim.db.write_text("written by 1.1.0")
    sim.on = set()                              # stopped while the helper was away
    sim.helper.recover()
    assert sim.version == "1.1.0" and sim.on and sim.db.read_text() == "written by 1.1.0"


def test_recovery_completes_a_half_started_app(box):
    sim = Sim(box, ("web", "worker"))
    sim.crash_at("wait", "update", "1.1.0")
    sim.on = {"web"}
    assert "worker" in sim.helper.unhealthy(sim.app, {"web": sim.image})
    sim.helper.recover()
    assert sim.on == {"web", "worker"} and sim.version == "1.1.0"


def test_undo_keeps_the_data_it_replaces(sim):
    sim.crash_at("wait", "update", "1.1.0")
    sim.db.write_text("written by 1.1.0")
    sim.sick = {"1.1.0"}
    sim.helper.recover()
    kept = [p for p in (sim.box / "state/backups/notes/undone").rglob("0")]
    assert [p.read_text() for p in kept] == ["written by 1.1.0"]
    assert str(kept[0].parent) in " ".join(sim.helper.jobs["notes"].steps)


def test_undo_works_if_the_new_version_removed_its_data(sim):
    sim.crash_at("wait", "update", "1.1.0")
    sim.db.unlink()
    sim.sick = {"1.1.0"}
    sim.helper.recover()
    assert sim.version == "1.0.0" and sim.db.read_text() == "data 1.0.0"


def test_damaged_state_does_not_stop_other_recoveries(box):
    sim = Sim(box)
    sim.crash_at("wait", "update", "1.1.0")
    (box / "state/apps/broken.json").write_text("{")
    other = h.App("broken", {"dir": str(box / "app"), "services": ["web"], "update": {
        "workflow": "a/b/.github/workflows/r.yml", "images": {"web": IMAGE}}})
    sim.helper.cfg.apps = {"broken": other} | sim.helper.cfg.apps
    leftover = box / "state/backups/notes/update/1.0.0-to-1.1.0/.partial-x"
    leftover.mkdir()
    sim.helper.recover()
    assert sim.version == "1.1.0" and "pending" not in sim.state() and not leftover.exists()
    assert sim.helper.jobs["broken"].state == "failed"


def test_crash_during_copy_starts_the_app_again(sim, monkeypatch):
    def die(*a):
        raise Crash
    monkeypatch.setattr(sim.helper, "make_backup", die)
    sim.crash_at("none", "update", "1.1.0")
    assert not sim.on
    sim.helper.recover()
    assert sim.on and sim.version == "1.0.0" and "pending" not in sim.state()


def test_crash_while_undoing_never_restores_twice(sim):
    sim.sick = {"1.1.0"}
    up, calls = sim.compose, []

    def second_up_dies(app, verb, *a, **k):
        calls.append(verb)
        if calls.count("up") == 2:
            raise Crash
        up(app, verb, *a, **k)
    sim.helper.compose = second_up_dies
    sim.crash_at("none", "update", "1.1.0")
    sim.db.write_text("newer")
    sim.helper.recover()
    assert sim.version == "1.0.0" and sim.db.read_text() == "newer"


def test_failed_recovery_can_be_repeated_with_go_back(sim):
    sim.crash_at("wait", "update", "1.1.0")
    sim.sick = {"1.0.0", "1.1.0"}
    sim.helper.recover()
    assert sim.helper.jobs["notes"].state == "failed"
    s = sim.helper.status_one(sim.app)
    assert s["interrupted"] and s["previous"] == "1.0.0" and not s["update_available"]
    for op in ("restart", "update"):
        assert not sim.helper.handle({"op": op, "app": "notes", "version": "x"})["ok"]
    sim.sick = set()
    sim.change("rollback")
    assert sim.version == "1.0.0" and "pending" not in sim.state()


def test_copy_from_before_the_update_survives_switching(sim):
    sim.change("update", "1.1.0")
    for i in range(6):
        sim.db.write_text(f"later {i}")
        sim.change("rollback")
    texts = [p.read_text() for p in (sim.box / "state/backups/notes").rglob("0")]
    assert "data 1.0.0" in texts and len(texts) <= 6


def test_failed_updates_push_out_no_copies(sim):
    sim.change("update", "1.1.0")
    sim.sick = {"1.2.0"}
    for _ in range(6):
        with pytest.raises(h.Refused, match="undone"):
            sim.change("update", "1.2.0")
    copies = list((sim.box / "state/backups/notes/update").rglob("0"))
    assert [p.read_text() for p in copies] == ["data 1.0.0"] and sim.version == "1.1.0"


def test_hourly_limit_is_in_the_helper(sim):
    def ask():
        answer = sim.helper.handle({"op": "rollback", "app": "notes"})
        while sim.helper.lock.locked():
            time.sleep(0.01)
        return answer
    sim.change("update", "1.1.0")
    assert [ask()["ok"] for _ in range(4)] == [True, True, True, False]


def test_nothing_older_than_the_highest_ever(helper):
    state = {"highest": "1.5.0"}
    assert not helper.newer("1.4.0", "1.3.0", state)
    assert helper.newer("1.5.0", "1.3.0", state)       # again after going back
    assert not helper.newer("9.0.0", "latest", {})


def test_starting_version_only_fills_a_gap(box):
    helper = h.Helper(h.Config(config(box, 'starting_version = "1.5.0"')))
    app = helper.cfg.apps["notes"]

    def running(tag):
        return helper.current(app, {"web": {"Config": {"Image": f"{IMAGE}:{tag}"}}}, {})
    assert running("latest") == "1.5.0" and running("1.7.0") == "1.7.0"


@pytest.mark.parametrize("code,ok", [(200, True), (302, True), (404, False), (500, False)])
def test_health_address_accepts_a_redirect(helper, code, ok):
    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(code)
            self.send_header("Location", "/login")
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=server.handle_request, daemon=True).start()
    app = helper.cfg.apps["notes"]
    app.health_url = f"http://127.0.0.1:{server.server_port}/"
    helper.containers = lambda a: {"web": {"State": {"Status": "running"}}}
    assert (helper.unhealthy(app, {}) is None) is ok
    server.server_close()
