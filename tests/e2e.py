#!/usr/bin/env python3
"""End to end with real Docker and a real signed public image (podinfo).

Run as root. Needs docker, cosign and internet:  python3 tests/e2e.py
Set TAP_DEPLOY_TRUSTED_ROOT to a trusted_root.json where cosign can't fetch it itself.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "helper"))
import tap_deploy_helper as h  # noqa: E402

IMAGE, OLD = "docker.io/stefanprodan/podinfo", "7.0.0"
PORT = 18095
box = Path(tempfile.mkdtemp(dir="/root", prefix="tap-deploy-e2e-"))
app = box / "demo"


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def setup(workflow="stefanprodan/podinfo/.github/workflows/release.yml", health="readyz"):
    root = os.environ.get("TAP_DEPLOY_TRUSTED_ROOT")
    (box / "helper.toml").write_text(f'''
[helper]
web_uid = 8010
socket = "{box}/run/s.sock"
state_dir = "{box}/state"
cosign = "{shutil.which("cosign")}"
docker = "{shutil.which("docker")}"
{f'trusted_root = "{root}"' if root else ""}
[apps.demo]
dir = "{app}"
services = ["web"]
[apps.demo.update]
workflow = "{workflow}"
images = {{ web = "{IMAGE}" }}
git_tag = "{{version}}"
backup = ["data/app.db"]
health_timeout = 25
health_url = "http://127.0.0.1:{PORT}/{health}"
''')
    return h.Helper(h.Config(box / "helper.toml"))


def job(helper, **req):
    answer = helper.handle(req | {"app": "demo", "user": "e2e"})
    assert answer["ok"], answer
    while (j := helper.handle({"op": "status", "app": "demo"})["apps"][0])["job"][
            "state"] == "running":
        time.sleep(0.5)
    print(f"  {req['op']}: {j['job']['state']}", *j["job"]["steps"], sep="\n    ")
    return j


def main():
    (app / "data").mkdir(parents=True)
    (box / "run").mkdir()
    db = app / "data/app.db"
    db.write_text("original")
    (app / "compose.yml").write_text(f'''
services:
  web:
    image: {IMAGE}:{OLD}
    ports: ["127.0.0.1:{PORT}:9898"]
    volumes: ["./data:/data"]
''')
    sh("docker", "compose", "up", "-d", cwd=app)
    helper = setup()
    new = helper.handle({"op": "check", "app": "demo"})["latest"]
    print(f"{OLD} runs, {new} is the newest")

    print("signed by another workflow: refused")
    s = job(setup("stefanprodan/podinfo/.github/workflows/test.yml"), op="update", version=new)
    assert s["job"]["state"] == "failed" and s["version"] == OLD
    assert "Signature check failed" in s["job"]["steps"][-1]
    assert not (app / "compose.override.yml").exists()

    print("new version never gets healthy: old one and its data come back")
    broken = setup(health="status/500")
    real = broken.wait_healthy

    def spoil(a, pins):                    # the new version changed the data before failing
        if IMAGE + "@" in pins["web"] and db.read_text() == "original" and not spoil.done:
            spoil.done = True
            db.write_text("migrated")
            real(a, pins)
        a.health_url = None                # the old version is fine
        real(a, pins)
    spoil.done = False
    broken.wait_healthy = spoil
    s = job(broken, op="update", version=new)
    assert s["job"]["state"] == "failed" and s["version"] == OLD, s
    assert db.read_text() == "original"

    print("good update")
    helper = setup()
    s = job(helper, op="update", version=new)
    assert s["job"]["state"] == "done" and s["version"] == new and s["previous"] == OLD, s
    assert "@sha256:" in s["services"][0]["image"]
    before = s["services"][0]["since"]
    sh("docker", "compose", "up", "-d", cwd=app)      # by hand: must keep the pinned image
    s = helper.handle({"op": "status", "app": "demo"})["apps"][0]
    assert s["services"][0]["since"] == before and s["version"] == new

    print("logs, restart, going back")
    assert "Starting podinfo" in helper.handle({"op": "logs", "app": "demo"})["text"]
    assert job(helper, op="restart")["job"]["state"] == "done"
    db.write_text("today")
    s = job(helper, op="rollback")
    assert s["job"]["state"] == "done" and s["version"] == OLD and s["previous"] == new, s
    assert db.read_text() == "today"

    print("socket: only root and the web user get an answer")
    server = h.Server(helper)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ask = ("import socket,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(20);"
           "s.connect('/run/x/s.sock');s.sendall(b'{\"op\":\"status\"}\\n');"
           "print(s.makefile().readline())")
    os.chmod(box / "run", 0o755)
    os.chmod(box / "run/s.sock", 0o666)     # even with open file permissions
    for uid, ok in (("8010", True), ("8011", False)):
        out = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "-u", uid, "-v",
             f"{box}/run:/run/x", "python:3.13-slim", "python", "-c", ask],
            capture_output=True, text=True).stdout.strip()
        assert bool(out) is ok and (not ok or json.loads(out)["ok"]), out
        print(f"  uid {uid}: {'answer' if out else 'nothing'}")
    print("all good")


try:
    main()
finally:
    subprocess.run(["docker", "compose", "down", "-t", "2"], cwd=app, capture_output=True)
    shutil.rmtree(box)
