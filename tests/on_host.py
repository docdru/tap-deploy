#!/usr/bin/env python3
"""Start both containers with the real compose file, as docs/install.md does, and update an app.

Changes the machine it runs on, so it only runs on a throwaway one, such as in CI.
"""
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

if os.environ.get("THROWAWAY_MACHINE") != "yes":
    sys.exit("This changes the system. Only for throwaway machines.")
ROOT = Path(__file__).resolve().parent.parent
IMAGE, OLD, PORT = "docker.io/stefanprodan/podinfo", "7.0.0", 18096
APP, PLAIN = Path("/opt/demo"), Path("/opt/plain")
TRUSTED_ROOT = os.environ.get("TAP_DEPLOY_TRUSTED_ROOT")      # below /opt, see e2e.py


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, **kw)


# Runs in the web container, so it also shows that the page reaches the helper.
CLIENT = """
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect("/run/tap-deploy/helper.sock")
s.sendall(sys.argv[1].encode() + b"\\n")
print(s.makefile().readline())
"""


FLOOD = """
import socket, threading, time
end, count = time.time() + 30, []
def ask():
    while time.time() < end:
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(60)
            s.connect("/run/tap-deploy/helper.sock")
            s.sendall(b'{\\"op\\": \\"logs\\", \\"app\\": \\"demo\\", \\"lines\\": 1000}\\n')
            if b'"ok": true' in s.makefile("rb").readline()[:20]:
                count.append(1)
        except OSError:
            time.sleep(0.1)
all = [threading.Thread(target=ask) for _ in range(15)]
[t.start() for t in all]
[t.join() for t in all]
print(len(count))
"""


def ask(**req):
    end = time.time() + 60
    while True:
        p = subprocess.run(["docker", "exec", "tap-deploy", "python", "-c", CLIENT,
                            json.dumps(req)], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return json.loads(p.stdout)
        if time.time() > end:                   # not up yet, or killed by us
            raise SystemExit(p.stderr)
        time.sleep(0.3)


def status(app="demo"):
    return ask(op="status", app=app)["apps"][0]


def finished_update(app, version):
    assert ask(op="update", app=app, version=version, user="ci")["ok"]
    return finished(app)["job"]


def finished(app="demo"):
    end = time.time() + 180
    while not (s := status(app))["job"] or s["job"]["state"] == "running":
        assert time.time() < end, s
        time.sleep(0.5)
    print(json.dumps(s["job"], indent=1))
    return s


def kill_helper():
    """Like a crash: Docker sees the process die and starts the container again."""
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "tap-deploy-helper",
             capture_output=True).stdout.strip()
    os.kill(int(pid), signal.SIGKILL)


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
    PLAIN.mkdir()
    (PLAIN / "compose.yml").write_text(f"services:\n  web:\n    image: {IMAGE}:{OLD}\n")
    sh("docker", "compose", "up", "-d", cwd=PLAIN)

    base = Path("/opt/tap-deploy")
    (base / "state").mkdir(parents=True, mode=0o700)
    (base / "config").mkdir()
    (base / "config/web.toml").write_text('''
base_url = "https://updates.example.org"
issuer = "https://auth.example.org"
client_id = "tap-deploy"
client_secret_file = "/config/client.secret"
''')
    (base / "config/client.secret").write_text("x")
    text = (ROOT / "deploy/compose.yml").read_text()
    for name, folder in (("tap-deploy-helper", "helper"), ("tap-deploy", "web")):
        sh("docker", "build", "-q", "-t", f"{name}:test", ROOT / folder)
        text = re.sub(f"ghcr.io/OWNER/{name}@[^']*", f"{name}:test", text)
    (base / "compose.yml").write_text(text)
    (base / "helper.toml").write_text(f'''
[helper]
web_uid = 8010
{f'trusted_root = "{TRUSTED_ROOT}"' if TRUSTED_ROOT else ""}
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
[apps.plain]
dir = "{PLAIN}"
services = ["web"]
[apps.plain.update]
unsigned = true
wait_days = 1
images = {{ web = "{IMAGE}" }}
''')
    sh("docker", "compose", "up", "-d", cwd=base)

    new = ask(op="check", app="demo")["latest"]
    print(f"update {OLD} to {new}, and kill the helper once the new version starts")
    assert ask(op="update", app="demo", version=new, user="ci")["ok"]
    while True:
        j = status()["job"]
        if any(x.startswith("Starting") for x in j["steps"]):
            break
        assert j["state"] == "running", j
        time.sleep(0.2)
    kill_helper()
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

    print("the page asks for logs all the time while an update runs")
    flood = subprocess.Popen(["docker", "exec", "tap-deploy", "python", "-c", FLOOD],
                             stdout=subprocess.PIPE, text=True)
    assert ask(op="update", app="demo", version=new, user="ci")["ok"]
    assert finished()["version"] == new
    count = int(flood.communicate(timeout=120)[0])
    print("log requests answered:", count)
    assert count > 15

    print("go back with the data from before the update, and forward again")
    db = APP / "data/app.db"
    db.write_text("newer")
    for version, data in ((OLD, "original"), (new, "newer")):
        copy = status()["previous_copy"]
        assert copy
        assert ask(op="rollback", app="demo", version=version, data=copy, user="ci")["ok"]
        s = finished()
        assert s["version"] == version and db.read_text() == data, s

    print("an unsigned app: refused at first, installed after the wait")
    assert "has to wait" in finished_update("plain", new)["steps"][-1]
    seen = base / "state/apps/plain.seen.json"
    seen.write_text(json.dumps(json.loads(seen.read_text()) | {"since": time.time() - 86401}))
    job = finished_update("plain", new)
    assert job["state"] == "done" and status("plain")["version"] == new, job

    print("the page can't reach Docker or the helper's files")
    for path in ("/var/run/docker.sock", "/opt"):
        assert subprocess.run(["docker", "exec", "tap-deploy", "ls", path],
                              capture_output=True).stdout == b"", path
    print("the helper doesn't start while its folder is missing")
    sh("docker", "compose", "stop", "helper", cwd=base)
    (base / "state").rename(base / "away")
    assert subprocess.run(["docker", "start", "tap-deploy-helper"]).returncode
    assert not (base / "state").exists()
    (base / "away").rename(base / "state")
    sh("docker", "compose", "up", "-d", cwd=base)
    assert status()["version"] == new
    print("all good")


try:
    main()
finally:
    subprocess.run(["docker", "logs", "--tail", "60", "tap-deploy-helper"])
