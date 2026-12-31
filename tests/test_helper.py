"""Helper rules that need no Docker. Paths live under /root: only root may own them."""
import http.server
import io
import json
import os
import re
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


@pytest.mark.parametrize("uid", ["true", "0", "-1", '"8010"', "8010.0"])
def test_web_uid_is_a_plain_number(box, uid):
    f = config(box)
    f.write_text(f.read_text().replace("web_uid = 8010", f"web_uid = {uid}"))
    with pytest.raises(h.Refused, match="web_uid"):
        h.Config(f)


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


DAY = 86400


def unsigned(box, extra="wait_days = 3"):
    f = config(box, f"unsigned = true\n{extra}")
    f.write_text(re.sub("workflow = .*\n", "", f.read_text()))
    helper = h.Helper(h.Config(f))
    return helper, helper.cfg.apps["notes"]


@pytest.fixture
def clock(monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(h.time, "time", lambda: now[0])
    return now


def keep_seeing(helper, app, clock, days):
    for _ in range(days):
        clock[0] += DAY
        helper.newest(app, fresh=True)


def test_unsigned_waits_and_then_installs_the_image_it_saw(box, registry, monkeypatch, clock):
    helper, app = unsigned(box)
    calls, cmds = swap_calls(helper, monkeypatch), []
    monkeypatch.setattr(helper, "run", lambda argv, *a, **k: cmds.append([*map(str, argv)]) or "")
    assert helper.newest(app) == "1.10.0"
    keep_seeing(helper, app, clock, 2)
    clock[0] += DAY - 3600
    helper, app = unsigned(box)                 # a restart keeps the date
    calls = swap_calls(helper, monkeypatch)
    monkeypatch.setattr(helper, "run", lambda argv, *a, **k: cmds.append([*map(str, argv)]) or "")
    with pytest.raises(h.Refused, match="1 hour left. Nothing changed"):
        helper.update(app, "1.10.0", h.Job("update", "alice"))
    st = helper.status_one(app)
    assert not st["update_available"] and st["waits_until"] == clock[0] + 3600 and st["unsigned"]
    clock[0] += 3600 - 90
    with pytest.raises(h.Refused, match="2 minutes left. Nothing changed"):
        helper.update(app, "1.10.0", h.Job("update", "alice"))
    assert not calls and not cmds
    clock[0] += 90
    assert helper.status_one(app)["update_available"]
    helper.update(app, "1.10.0", h.Job("update", "alice"))
    assert calls[0]["pins"] == {"web": f"{IMAGE}@{D1}"}
    assert [c[1:] for c in cmds] == [["pull", "-q", f"{IMAGE}@{D1}"]]      # and no cosign


@pytest.mark.parametrize("tags,digests,replaced", [
    (["1.10.0"], {"1.10.0": D2}, True),                             # the tag was moved
    (["1.10.0", "1.10.1"], {"1.10.0": D1, "1.10.1": D2}, False)])   # a quick fix came out
def test_the_wait_starts_again(box, registry, monkeypatch, clock, tags, digests, replaced):
    helper, app = unsigned(box)
    calls = swap_calls(helper, monkeypatch)
    monkeypatch.setattr(helper, "run", lambda *a, **k: pytest.fail("ran a command"))
    helper.newest(app)
    keep_seeing(helper, app, clock, 5)
    h.Registry.tag_list, h.Registry.digests = tags, digests
    with pytest.raises(h.Refused, match="72 hours"):
        helper.update(app, tags[-1], h.Job("update", "alice"))
    st = helper.status_one(app)
    assert st["replaced"] == replaced and st["waits_until"] and not calls


@pytest.mark.parametrize("hidden", [[], ["1.9.0"], OSError("down")])
def test_a_version_that_was_hidden_waits_again(box, registry, monkeypatch, clock, hidden):
    helper, app = unsigned(box)
    helper.newest(app)
    h.Registry.digests = {"1.10.0": D1, "1.9.0": D2}
    everything, start = h.Registry.tag_list, clock[0]

    def tags(self):
        if isinstance(hidden, Exception):
            raise hidden
        return hidden
    with monkeypatch.context() as m:
        m.setattr(h.Registry, "tags", tags)
        for _ in range(3):
            clock[0] += DAY
            helper.handle({"op": "check", "app": "notes"})
    assert h.Registry.tag_list == everything
    helper.newest(app, fresh=True)
    assert helper.latest["notes"]["ready"] == start + 6 * DAY
    assert not helper.latest["notes"]["replaced"]


def test_a_short_gap_does_not_matter(box, registry, clock):
    helper, app = unsigned(box)
    helper.newest(app)
    start = clock[0]
    clock[0] += 1.5 * DAY
    helper.newest(app, fresh=True)
    assert helper.latest["notes"]["ready"] == start + 3 * DAY


def test_a_replaced_image_is_noticed_after_hiding_it(box, registry, clock):
    helper, app = unsigned(box)
    helper.newest(app)
    h.Registry.tag_list, h.Registry.digests = ["1.9.0"], {"1.9.0": D1}
    helper.newest(app, fresh=True)
    h.Registry.tag_list, h.Registry.digests = ["1.10.0"], {"1.10.0": D2}
    for days in (0, 1, 2):                      # and it stays known
        keep_seeing(helper, app, clock, days)
        helper.newest(app, fresh=True)
        assert helper.latest["notes"]["replaced"]


def test_a_clock_that_was_wrong_shortens_nothing(box, registry, clock):
    right, clock[0] = clock[0], 1000.0
    helper, app = unsigned(box)
    helper.newest(app)
    clock[0] = right
    helper.newest(app, fresh=True)
    assert helper.latest["notes"]["ready"] == right + 3 * DAY


@pytest.mark.parametrize("damage", [
    '{"history": []}', '{"history": {"1.10.0": 5}}', "",
    "[]", "{}", '{"version": "1.10.0"}', "future"])
def test_a_damaged_date_starts_the_wait_again(box, registry, clock, damage):
    helper, app = unsigned(box)
    helper.newest(app)
    f = box / "state/apps/notes.seen.json"
    f.write_text(json.dumps(json.loads(f.read_text()) | {"last": clock[0] + 9 * DAY})
                 if damage == "future" else damage)
    helper.newest(app, fresh=True)
    assert helper.latest["notes"]["ready"] == clock[0] + 3 * DAY


@pytest.mark.parametrize("extra", [
    "wait_days = 0", "wait_days = 31", "wait_days = true", 'wait_days = "3"', 'below = "3"',
    'notes = "http://example.org"', 'workflow = "alice/notes/.github/workflows/release.yml"'])
def test_bad_unsigned_config_is_refused(box, extra):
    f = config(box, "unsigned = true")
    f.write_text(re.sub("workflow = .*", extra, f.read_text()))
    with pytest.raises(h.Refused):
        h.Config(f)


@pytest.mark.parametrize("extra", ["wait_days = 3", 'unsigned = "yes"', "unsigned = false"])
def test_signed_stays_the_default(box, extra):
    f = config(box, extra)
    if extra == "unsigned = false":
        f.write_text(re.sub("workflow = .*", "", f.read_text()))
    with pytest.raises(h.Refused):
        h.Config(f)


@pytest.mark.parametrize("notes,repo", [
    ("https://github.com/bob/photos/releases", "bob/photos"), ("https://example.org/news", None)])
def test_notes_of_an_unsigned_app(box, notes, repo):
    assert unsigned(box, f'notes = "{notes}"')[1].repo == repo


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

    def change(self, action, version=None, data=False):
        job = h.Job(action, "alice", version)
        if action == "rollback":
            copy = Path(self.state()["previous"]["data"]).name if data is True else data
            copy = None if data is False else copy
            self.helper.rollback(self.app, job, copy, version)
        else:
            state = self.helper.load(self.app)
            old = {"version": self.version, "pins": {"web": self.image}}
            self.helper.swap(self.app, job, state, old,
                             {"version": version, "pins": {"web": f"{IMAGE}:{version}"}})

    def crash_at(self, where, action, version=None, data=False):
        self.crash = where
        with pytest.raises(Crash):
            self.change(action, version, data)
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


def updated(sim):
    """1.1.0 runs, with newer data than the copy from before the update."""
    sim.change("update", "1.1.0")
    sim.db.write_text("data 1.1.0")
    Path(f"{sim.db}-wal").write_text("wal 1.1.0")


def test_go_back_with_the_data_and_forward_again(sim):
    updated(sim)
    journal = Path(f"{sim.db}-journal")
    journal.write_text("journal 1.1.0")
    sim.change("rollback", "1.0.0", data=True)
    assert sim.version == "1.0.0" and sim.db.read_text() == "data 1.0.0"
    assert not Path(f"{sim.db}-wal").exists()
    assert not journal.exists()
    sim.change("rollback", "1.1.0", data=True)
    assert sim.version == "1.1.0" and sim.db.read_text() == "data 1.1.0"
    assert Path(f"{sim.db}-wal").read_text() == "wal 1.1.0"
    assert journal.read_text() == "journal 1.1.0"


def test_go_back_keeps_the_data_unless_told_otherwise(sim):
    updated(sim)
    sim.change("rollback", "1.0.0")
    assert sim.version == "1.0.0" and sim.db.read_text() == "data 1.1.0"


def test_status_tells_from_when_the_data_is(sim):
    assert sim.helper.status_one(sim.app)["previous_data"] is None
    updated(sim)
    assert abs(sim.helper.status_one(sim.app)["previous_data"] - time.time()) < 60
    shutil.rmtree(sim.state()["previous"]["data"])
    assert sim.helper.status_one(sim.app)["previous_data"] is None


@pytest.mark.parametrize("change", ["no copy", "other files", "other version"])
def test_go_back_with_data_that_does_not_fit_is_refused(sim, change):
    updated(sim)
    if change == "no copy":
        shutil.rmtree(sim.state()["previous"]["data"])
    elif change == "other files":
        sim.app.backup = ["data/other.db", "data/app.db"]
    with pytest.raises(h.Refused, match="Nothing changed"):
        sim.change("rollback", "0.9.0" if change == "other version" else "1.0.0", data=True)
    assert sim.version == "1.1.0" and sim.db.read_text() == "data 1.1.0"


@pytest.mark.parametrize("more", [{"data": "x"}, {"data": True, "version": "1.0.0"},
                                  {"data": ["x"], "version": "1.0.0"},
                                  {"version": 1}, {"version": ["1.0.0"]}])
def test_bad_go_back_requests(sim, more):
    updated(sim)
    answer = sim.helper.handle({"op": "rollback", "app": "notes"} | more)
    assert answer == {"ok": False, "error": "bad request"}
    assert not sim.helper.jobs


def test_only_the_copy_that_the_page_showed(sim):
    updated(sim)
    shown = Path(sim.state()["previous"]["data"]).name
    sim.change("rollback", "1.0.0")
    sim.db.write_text("later")
    sim.change("rollback", "1.1.0")
    with pytest.raises(h.Refused, match="not the one"):     # same version, newer copy
        sim.change("rollback", "1.0.0", data=shown)
    for name in ("", "..", "../../x", shown + "/."):
        with pytest.raises(h.Refused, match="not the one"):
            sim.change("rollback", "1.0.0", data=name)
    assert sim.version == "1.1.0" and sim.db.read_text() == "later"


@pytest.mark.parametrize("data", [False, True])
def test_full_disk_is_noticed_before_the_app_stops(sim, monkeypatch, data):
    updated(sim)
    size = sum(p.stat().st_size for p in sim.db.parent.iterdir())
    free = [3 * size + h.SPARE_SPACE - 1]
    monkeypatch.setattr(h.shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(0, 0, free[0]))
    sim.crash = "stop"          # would fail the test
    for change in (("rollback", "1.0.0", data), ("update", "1.2.0")):
        with pytest.raises(h.Refused, match="disk space.*Nothing changed"):
            sim.change(*change)
    assert sim.on == {"web"} and "pending" not in sim.state()
    sim.crash = None
    free[0] += 1
    sim.change("rollback", "1.0.0", data)
    assert sim.version == "1.0.0"


@pytest.mark.parametrize("data", [False, True])
def test_backup_list_changed_during_a_change(sim, data):
    updated(sim)
    other = sim.db.with_name("other.db")
    other.write_text("other")
    sim.crash_at("up", *(("rollback", "1.0.0", True) if data else ("update", "1.2.0")))
    sim.sick = {"1.0.0", "1.2.0"}
    before, right = sim.db.read_text(), sim.app.backup
    sim.app.backup = ["data/other.db", "data/app.db"]
    sim.helper.recover()
    job = sim.helper.jobs["notes"]
    assert job.state == "failed" and '["data/app.db"]' in job.steps[-1]
    assert other.read_text() == "other" and sim.db.read_text() == before
    assert "pending" in sim.state()
    sim.app.backup = right
    sim.helper.recover()
    assert sim.version == "1.1.0" and sim.db.read_text() == "data 1.1.0"


def test_kept_change_remembers_its_own_backup_list(sim):
    updated(sim)
    sim.crash_at("up", "update", "1.2.0")
    sim.app.backup = ["data/other.db", "data/app.db"]
    sim.helper.recover()
    assert sim.version == "1.2.0" and sim.helper.status_one(sim.app)["previous_data"] is None


def test_failed_go_back_with_data_brings_the_current_data_back(sim):
    updated(sim)
    sim.sick = {"1.0.0"}
    with pytest.raises(h.Refused, match="undone"):
        sim.change("rollback", "1.0.0", data=True)
    assert sim.version == "1.1.0" and sim.db.read_text() == "data 1.1.0"
    sim.sick = set()
    sim.change("rollback", "1.0.0", data=True)      # its copy is still there
    assert sim.db.read_text() == "data 1.0.0"


@pytest.mark.parametrize("done", [False, True])
def test_crash_while_the_old_data_is_put_back(sim, monkeypatch, done):
    updated(sim)
    restore = sim.helper.restore_backup

    def dies(app, backup):
        if done:
            restore(app, backup)
        else:
            sim.db.write_text("half")
        raise Crash
    monkeypatch.setattr(sim.helper, "restore_backup", dies)
    sim.crash_at("none", "rollback", "1.0.0", data=True)
    sim.helper.recover()
    assert sim.version == "1.1.0" and sim.db.read_text() == "data 1.1.0"
    assert "pending" not in sim.state()


def test_crash_after_start_keeps_the_old_data(sim):
    updated(sim)
    sim.crash_at("wait", "rollback", "1.0.0", data=True)
    sim.helper.recover()
    assert sim.version == "1.0.0" and sim.db.read_text() == "data 1.0.0"
    sim.change("rollback", "1.1.0", data=True)
    assert sim.db.read_text() == "data 1.1.0"


def test_page_from_before_an_interruption_undoes_nothing(sim):
    updated(sim)
    sim.crash_at("wait", "update", "1.2.0")
    with pytest.raises(h.Refused, match="interrupted"):
        sim.change("rollback", "1.0.0", data=True)
    assert "pending" in sim.state()


def test_switching_never_pushes_out_replaced_data(sim):
    updated(sim)
    versions = ["1.0.0", "1.1.0"]
    for i in range(h.MAX_REPLACED):
        sim.db.write_text(f"mine {i}")
        sim.change("rollback", versions[i % 2], data=True)
    for i in range(6):
        sim.change("rollback", versions[i % 2])
    with pytest.raises(h.Refused, match="already replaced"):
        sim.change("rollback", versions[0], data=True)
    copies = list((sim.box / "state/backups/notes/replaced").rglob("0"))
    assert {p.read_text() for p in copies} == {f"mine {i}" for i in range(h.MAX_REPLACED)}
    for p in copies:
        os.utime(p.parent, (1, 1))
    sim.change("rollback", versions[0], data=True)
    assert len(list((sim.box / "state/backups/notes/replaced").rglob("0"))) == 1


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


def watching(box, watch='image = "ghcr.io/bob/photos"', files=""):
    f = config(box, f"{files}\n[apps.notes.watch]\n{watch}" if watch else files, update=False)
    helper = h.Helper(h.Config(f))
    return helper, helper.cfg.apps["notes"]


def container(image, **labels):
    return {"web": {"Config": {"Image": image, "Labels": labels}, "State": {"Status": "running"}}}


@pytest.mark.parametrize("watched,tag,running,label,version", [
    ("ghcr.io/bob/photos", "{version}", "ghcr.io/bob/photos:1.2.3", None, "1.2.3"),
    ("ghcr.io/bob/photos", "v{version}", f"ghcr.io/bob/photos:v1.2.3@{D1}", None, "1.2.3"),
    ("ghcr.io/bob/photos", "{version}", "ghcr.io/bob/photos:release", "v1.2.3", "1.2.3"),
    ("ghcr.io/bob/photos", "{version}", "ghcr.io/bob/photos", None, "latest"),
    ("ghcr.io/bob/photos", "{version}", "ghcr.io/bob/other:1.2.3", None, None),
    ("docker.io/library/redis", "{version}", "redis:8.0.1", None, "8.0.1"),
    ("docker.io/bob/photos", "{version}", "bob/photos:1.2-latest", None, "1.2-latest"),
    ("localhost:5000/photos", "{version}", "localhost:5000/photos:1.0.0", None, "1.0.0")])
def test_watched_version(box, watched, tag, running, label, version):
    helper, app = watching(box, f'image = "{watched}"\nimage_tag = "{tag}"')
    labels = {"org.opencontainers.image.version": label} if label else {}
    assert helper.current(app, container(running, **labels), {}) == version


@pytest.mark.parametrize("running,below,latest,hint", [
    ("1.9.0", "", "2.1.0", True), ("2.1.0", "", "2.1.0", False), ("2.2.0", "", "2.1.0", False),
    ("1.9.0", 'below = "2.0.0"', "1.10.0", True)])
def test_hint_but_no_update(box, monkeypatch, running, below, latest, hint):
    monkeypatch.setattr(h.Registry, "tags", lambda self: ["1.9.0", "1.10.0", "2.1.0", "3.0.0-rc1"])
    monkeypatch.setattr(h.Registry, "digest", lambda self, tag: "sha256:" + tag)
    helper, app = watching(box, f'image = "ghcr.io/bob/photos"\n{below}\n'
                                'notes = "https://example.org/notes"')
    helper.containers = lambda a: container(f"ghcr.io/bob/photos:{running}")
    assert helper.handle({"op": "check", "app": "notes"})["latest"] == latest
    st = helper.handle({"op": "status"})["apps"][0]
    assert (st["newer_out"], st["update_available"], st["updatable"]) == (hint, False, False)
    assert st["notes"] == "https://example.org/notes"
    for op in ("update", "rollback"):
        answer = helper.handle({"op": op, "app": "notes", "version": latest})
        assert "not set up" in answer["error"]


@pytest.mark.parametrize("digests,version,hint", [
    (["x@sha256:1.9.0"], "1.9.0", True), (["x@sha256:2.1.0", "y@sha256:1.9.0"], "2.1.0", False),
    (["x@sha256:old"], "latest", False), (None, "latest", False),
    ("gone", "latest", False)])
def test_floating_tag_is_recognised_by_its_digest(box, monkeypatch, digests, version, hint):
    def digest(self, tag):
        if tag == "1.10.0":
            raise h.Refused("gone")
        return "sha256:" + tag
    monkeypatch.setattr(h.Registry, "tags", lambda self: ["1.9.0", "1.10.0", "2.1.0"])
    monkeypatch.setattr(h.Registry, "digest", digest)
    helper, app = watching(box)
    running = container("ghcr.io/bob/photos:latest")
    running["web"]["Image"] = "sha256:id"
    helper.containers = lambda a: running
    helper.run = lambda argv, *a, **k: "" if digests == "gone" else json.dumps(
        [{"RepoDigests": digests}])
    helper.newest(app)
    st = helper.status_one(app)
    assert (st["version"], st["newer_out"], st["error"]) == (version, hint, None)


@pytest.mark.parametrize("watch", [
    'image = "bob/photos"', 'image = "ghcr.io/bob/photos:1"', 'notes = "https://example.org"',
    'image = "ghcr.io/bob/photos"\nnotes = "javascript:alert(1)"',
    'image = "ghcr.io/bob/photos"\nbelow = "3"', 'image = "ghcr.io/bob/photos"\nimage_tag = "x"',
    'image = "ghcr.io/bob/photos"\nworkflow = "x"'])
def test_bad_watch_is_refused(box, watch):
    with pytest.raises(h.Refused):
        watching(box, watch)


def test_watch_and_update_together_are_refused(box):
    with pytest.raises(h.Refused, match="either"):
        h.Config(config(box, '[apps.notes.watch]\nimage = "ghcr.io/bob/photos"'))


def test_daily_check_goes_on_after_an_error(box, monkeypatch):
    helper, app = watching(box)
    helper.cfg.apps = {"first": app, "second": app, "third": app}
    seen = []

    def newest(a, fresh):
        seen.append(fresh)
        raise [h.Refused("down"), ValueError("odd"), h.Refused("down")][len(seen) - 1]
    helper.newest = newest

    def sleep(seconds):
        assert seconds == h.CHECK_RETRY
        raise Crash
    monkeypatch.setattr(h.time, "sleep", sleep)
    with pytest.raises(Crash):
        helper.check_daily()
    assert seen == [True] * 3


def test_failed_check_is_not_repeated_at_once(box, monkeypatch):
    helper, app = watching(box)
    asked = []

    def tags(self):
        asked.append(1)
        raise OSError("down")
    monkeypatch.setattr(h.Registry, "tags", tags)
    for _ in range(5):
        assert "down" in helper.handle({"op": "check", "app": "notes"})["error"]
    assert len(asked) == 1
    monkeypatch.setattr(h, "CHECK_CACHE", 0)
    helper.handle({"op": "check", "app": "notes"})
    assert len(asked) == 2


def test_named_compose_files(box):
    helper, app = watching(box, "", 'files = ["photos.yml", "extras.yml"]')
    for name in ("photos.yml", "extras.yml"):
        with pytest.raises(h.Refused, match="missing"):
            helper.check_dir(app)
        (box / "app" / name).write_text("services: {}\n")
    (box / "app/.env").write_text("COMPOSE_FILE=photos.yml,extras.yml\nCOMPOSE_PATH_SEPARATOR=,\n")
    calls = []
    helper.run = lambda argv, *a, **k: calls.append((argv[1:], k["files"])) or ""
    helper.compose(app, "ps")
    named = ["-f", "photos.yml", "-f", "extras.yml"]
    assert calls == [(["compose", *named, "ps"], named)]
    (box / "app/.env").write_text("COMPOSE_ENV_FILES=/tmp/x\n")
    with pytest.raises(h.Refused, match="COMPOSE_FILE or similar"):
        helper.check_dir(app)
    (box / "app/.env").unlink()
    (box / "app/extras.yml").chmod(0o666)
    with pytest.raises(h.Refused, match="writable"):
        helper.check_dir(app)


@pytest.mark.parametrize("files", [
    '["../x.yml"]', '["/etc/x.yml"]', '["-x.yml"]', '["x"]', '"x.yml"'])
def test_bad_file_names_are_refused(box, files):
    with pytest.raises(h.Refused):
        watching(box, "", f"files = {files}")


def test_named_files_and_update_are_refused(box):
    f = config(box)
    f.write_text(f.read_text().replace('["web"]', '["web"]\nfiles = ["a.yml"]'))
    with pytest.raises(h.Refused, match="together"):
        h.Config(f)


@pytest.mark.parametrize("order", [1, -1])
def test_leftover_container_does_not_hide_the_running_one(box, helper, order):
    both = [{"Id": s, "Config": {"Labels": {"com.docker.compose.service": "web"}},
             "State": {"Status": s}} for s in ("running", "created")][::order]
    helper.compose = lambda *a, **k: "a b"
    helper.run = lambda *a, **k: json.dumps(both)
    assert helper.containers(helper.cfg.apps["notes"])["web"]["Id"] == "running"


def test_the_helper_itself_is_never_changed(helper):
    helper.compose = lambda *a, **k: "a"
    helper.run = lambda *a, **k: json.dumps([{"Config": {"Labels": {
        "com.docker.compose.service": "web", "tap-deploy.role": "helper"}},
        "State": {"Status": "running"}}])
    assert "can't change itself" in helper.handle({"op": "restart", "app": "notes"})["error"]
    assert "can't change itself" in helper.handle({"op": "status"})["apps"][0]["error"]
    for change in (lambda a, j: helper.update(a, "1.10.0", j), helper.rollback):
        helper.newest = lambda *a, **k: "1.10.0"
        (helper.cfg.state_dir / "apps/notes.json").write_text(json.dumps(
            {"previous": {"version": "1.0.0", "pins": {}}}))
        with pytest.raises(h.Refused, match="can't change itself"):
            change(helper.cfg.apps["notes"], h.Job("x", "alice"))


def test_many_requests_leave_room_for_a_running_change(helper, monkeypatch):
    monkeypatch.setattr(h, "READER_WAIT", 0.2)
    go, now, most = threading.Event(), [], []

    def busy(*a, **k):
        now.append(1)
        most.append(len(now))
        go.wait(5)
        now.pop()
        return ""
    helper.compose = busy
    answers = []
    asking = [threading.Thread(target=lambda op=op: answers.append(
        helper.handle({"op": op, "app": "notes"}))) for op in ["logs", "status"] * 8]
    for t in asking:
        t.start()
    done = threading.Event()
    helper.start(helper.cfg.apps["notes"], h.Job("update", "alice"), done.set)
    assert done.wait(2)                             # a change doesn't queue behind them
    time.sleep(0.4)
    go.set()
    for t in asking:
        t.join()
    assert max(most) == h.READERS
    assert sum(not a["ok"] for a in answers) == len(asking) - h.READERS
    assert helper.handle({"op": "logs", "app": "notes"})["ok"]


def registry_with(monkeypatch, pages):
    """A registry whose pages of tags are these texts, each with a link to the next one."""
    reg, asked = h.Registry(IMAGE), []

    class Answer(io.BytesIO):
        headers = {"Link": '</v2/x/tags/list?n=1000&last=x>; rel="next"'}

    def answer(req, timeout):
        asked.append(req.full_url)
        a = Answer(pages[min(len(asked), len(pages)) - 1].encode())
        if len(asked) == len(pages):
            a.headers = {}
        return a
    monkeypatch.setattr(h._opener, "open", answer)
    return reg, asked


def test_tags_of_all_pages_and_only_real_ones(monkeypatch):
    reg, asked = registry_with(monkeypatch, [
        '{"tags": ["1.0.0", 5, null, {}, "a b", "' + "x" * 129 + '"]}', '{"tags": null}',
        '{"tags": ["1.1.0"]}'])
    assert reg.tags() == ["1.0.0", "1.1.0"] and len(asked) == 3


@pytest.mark.parametrize("page", ["[]", "{", '{"tags": 5}', '"x"', "[" * 200_000,
                                  '{"tags": ["' + "x" * h.MAX_ANSWER + '"]}'])
def test_unusable_list_of_tags(monkeypatch, page):
    with pytest.raises(h.Refused, match="unreadable|too much"):
        registry_with(monkeypatch, [page])[0].tags()


def test_endless_list_of_tags(monkeypatch):
    page = json.dumps({"tags": [f"1.0.{i}" for i in range(9000)]})
    reg, asked = registry_with(monkeypatch, [page] * 100)
    with pytest.raises(h.Refused, match="too many tags"):
        reg.tags()
    assert len(asked) == h.MAX_TAGS // 9000 + 1


def signature(digest=D1, **more):
    return {"critical": {"identity": {"docker-reference": IMAGE},
                         "image": {"docker-manifest-digest": digest}}} | more


@pytest.mark.parametrize("answer, ok", [
    ([signature()], True),
    ([signature(optional=None)], True),
    ([signature(optional={"image": IMAGE})], True),
    ([signature(optional={"image": IMAGE + "-helper"})], False),
    ([signature(), signature(optional={"image": IMAGE + "-helper"})], False),
    ([signature(optional={"image": [IMAGE]})], False),
    ([signature(optional={"image": None})], False),
    ([signature(optional="x")], False),
    ([signature(D2)], False),
    ([], False),
])
def test_signature_names_digest_and_image(helper, monkeypatch, answer, ok):
    monkeypatch.setattr(helper, "run", lambda *a, **k: json.dumps(answer))
    app = helper.cfg.apps["notes"]
    if ok:
        helper.verify(app, IMAGE, D1, "1.2.3")
    else:
        with pytest.raises(h.Refused):
            helper.verify(app, IMAGE, D1, "1.2.3")
