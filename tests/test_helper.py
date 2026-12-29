"""Helper rules that need no Docker. Paths live under /root: only root may own them."""
import os
import shutil
import tempfile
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
                                             ("1.10.0", "1.11.0")])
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
    b = helper.make_backup(app, "1.0.0")
    db.write_text("new")
    Path(f"{db}-wal").unlink()
    Path(f"{db}-shm").write_text("new shm")
    helper.restore_backup(app, b)
    assert db.read_text() == "old" and db.stat().st_uid == 1234
    assert Path(f"{db}-wal").read_text() == "wal" and not Path(f"{db}-shm").exists()


@pytest.mark.parametrize("trap", ["file", "folder", "hardlink", "wal"])
def test_backup_never_follows_links_out(box, helper, trap):
    """A compromised app owns its data folder and may plant links for root to follow."""
    app, data = helper.cfg.apps["notes"], box / "app/data"
    secret = box / "secret"
    secret.write_text("root only")
    if trap == "file":
        (data / "app.db").symlink_to(secret)
    elif trap == "hardlink":
        os.link(secret, data / "app.db")
    elif trap == "wal":
        (data / "app.db").write_text("x")
        (data / "app.db-wal").symlink_to(secret)
    else:
        data.rmdir()
        (box / "elsewhere").mkdir()
        (box / "elsewhere/app.db").write_text("x")
        data.symlink_to(box / "elsewhere")
    with pytest.raises(h.Refused):
        helper.make_backup(app, "1.0.0")
    assert not list((helper.cfg.state_dir / "backups/notes").iterdir())


def test_registry_login_only_at_the_registry():
    r = h.Registry("ghcr.io/alice/notes")
    r.basic = "c2VjcmV0"
    for realm in ("https://evil.example.org/token", "http://ghcr.io/token",
                  "https://ghcr.io@evil.example.org/token"):
        with pytest.raises(h.Refused):
            r._token(f'Bearer realm="{realm}",service="ghcr.io"')
