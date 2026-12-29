#!/usr/bin/env python3
"""Install the helper as a systemd service, as docs/install.md does, and update an app.

Changes the machine it runs on, so it only runs on a throwaway one, such as in CI.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

if os.environ.get("THROWAWAY_MACHINE") != "yes":
    sys.exit("This changes the system. Only for throwaway machines.")
ROOT = Path(__file__).resolve().parent.parent
IMAGE, OLD, PORT = "docker.io/stefanprodan/podinfo", "7.0.0", 18096
APP = Path("/opt/demo")


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, **kw)


def ask(**req):
    end = time.time() + 60
    while True:
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(60)
                s.connect("/run/tap-deploy/helper.sock")
                s.sendall(json.dumps(req).encode() + b"\n")
                return json.loads(s.makefile().readline())
        except (OSError, ValueError):       # not up yet, or killed by us
            if time.time() > end:
                raise
            time.sleep(0.3)


def status():
    return ask(op="status", app="demo")["apps"][0]


def finished():
    end = time.time() + 180
    while not (s := status())["job"] or s["job"]["state"] == "running":
        assert time.time() < end, s
        time.sleep(0.5)
    print(json.dumps(s["job"], indent=1))
    return s


def main():
    os.chown("/opt", 0, 0)
    os.chmod("/opt", 0o755)     # noqa: S103
    if "system.posix_acl_default" in os.listxattr("/opt"):      # GitHub's runners have one
        os.removexattr("/opt", "system.posix_acl_default")
    (APP / "data").mkdir(parents=True)
    (APP / "data/app.db").write_text("original")
    os.chown(APP / "data", 1234, 1234)
    os.chmod(APP / "data", 0o700)
    (APP / "compose.yml").write_text(
        f'services:\n  web:\n    image: {IMAGE}:{OLD}\n    ports: ["127.0.0.1:{PORT}:9898"]\n')
    sh("docker", "compose", "up", "-d", cwd=APP)

    shutil.copy(shutil.which("cosign"), "/usr/local/bin/cosign")
    for src, dst, mode in (
            ("helper/tap_deploy_helper.py", "/usr/local/sbin/tap_deploy_helper.py", "755"),
            ("deploy/tap-deploy-helper.service", "/etc/systemd/system/", "644"),
            ("deploy/tap-deploy.tmpfiles.conf", "/etc/tmpfiles.d/tap-deploy.conf", "644")):
        sh("install", "-o", "root", "-g", "root", "-m", mode, ROOT / src, dst)
    Path("/etc/tap-deploy").mkdir(mode=0o700)
    Path("/etc/tap-deploy/helper.toml").write_text(f'''
[helper]
web_uid = 8010
[apps.demo]
dir = "{APP}"
services = ["web"]
[apps.demo.update]
workflow = "stefanprodan/podinfo/.github/workflows/release.yml"
images = {{ web = "{IMAGE}" }}
git_tag = "{{version}}"
backup = ["data/app.db"]
health_timeout = 60
health_url = "http://127.0.0.1:{PORT}/readyz"
''')
    sh("systemd-tmpfiles", "--create", "/etc/tmpfiles.d/tap-deploy.conf")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "tap-deploy-helper")

    new = ask(op="check", app="demo")["latest"]
    print(f"update {OLD} to {new}, and kill the helper once the new version starts")
    assert ask(op="update", app="demo", version=new, user="ci")["ok"]
    while True:
        j = status()["job"]
        if any(x.startswith("Starting") for x in j["steps"]):
            break
        assert j["state"] == "running", j
        time.sleep(0.2)
    sh("systemctl", "kill", "-s", "KILL", "tap-deploy-helper")
    s = finished()
    assert s["job"]["action"] == "recovery" and s["job"]["state"] == "done", s
    assert s["version"] in (OLD, new) and not s["interrupted"], s
    print("after the crash:", s["version"], s["services"])

    if s["version"] == OLD:
        assert ask(op="update", app="demo", version=new, user="ci")["ok"]
        assert finished()["version"] == new
    assert ask(op="rollback", app="demo", user="ci")["ok"]
    assert finished()["version"] == OLD
    assert (APP / "data/app.db").read_text() == "original"
    assert "podinfo" in ask(op="logs", app="demo")["text"]
    sh("systemctl", "stop", "tap-deploy-helper")
    print("all good")


try:
    main()
finally:
    subprocess.run(["journalctl", "-u", "tap-deploy-helper", "--no-pager", "-n", "60"])
