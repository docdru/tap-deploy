"""Run with: python3 .github/leakscan/test_leakscan.py

Values that the scanner must catch are put together at run time, so that this file
passes the scan itself. All of them are made up.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import leakscan  # noqa: E402

AT = "@"
WORDS = "Zoë Quux\nmüxli\nquux.example\n*frob*\n+99 00 111 22 33\n192.0.2.77\n"
SCRIPT = str(Path(__file__).with_name("leakscan.py"))
OK_MAIL = "1+x" + AT + "users.noreply.github.com"


def hits(text, words=""):
    return {what for what, _, _ in leakscan.scan_text(text, leakscan.load_words(words)[0])}


class Words(unittest.TestCase):
    def test_found(self):
        for text in ("by Zoë Quux.", "zoe.quux", "ZOE_QUUX", "zoequux", "zoë\nquux",
                     "Zoe\u0308 Quux", "MUEXLI", "muxli", "getMüxliCount", "muexli_2", "muexli2",
                     "www.quux.example/x", "unfrobbed",
                     "+9900" + "1112233", "+99 00 " + "111-22-33", "at 192.0.2.77."):  # fmt: skip
            self.assertIn("private word list", hits(text, WORDS), text)

    def test_not_found(self):
        for text in ("muexlix", "amuxli", "quuxXexample", "192.0.2.770", "zoe and some quux", ""):
            self.assertEqual(hits(text, WORDS), set(), text)

    def test_line_and_short_entries(self):
        words, short = leakscan.load_words("# note\n\nab\n* *\nabc")
        self.assertEqual((len(words), short), (1, [3, 4]))
        self.assertEqual(next(leakscan.scan_text("x\ny abc", words))[2], 2)

    def test_allow_does_not_cover_words(self):
        self.assertIn("private word list", hits("muxli leakscan:allow", WORDS))


class Patterns(unittest.TestCase):
    def test_found(self):
        for what, text in (
            ("email address", "x" + AT + "corp.io"),
            ("IP address", "a 5.6.7." + "8 b"),
            ("IP address", "192.168.7." + "9"),
            ("IP address", "2a00:1450:4001:" + "800::200e"),
            ("MAC address", "3c:22:fb:" + "12:34:56"),
            ("phone number", "+99 79 123 " + "45 67"),
            ("UUID", "3f2b8c1e-5d4a-4e6f-" + "9a7b-1c2d3e4f5a6b"),
            ("home directory", "/Users/" + "somebody/x"),
        ):
            self.assertEqual(hits(text), {what}, text)
            self.assertEqual(hits(text + " # leakscan:allow"), set(), text)

    def test_not_found(self):
        for text in ("a@example.org", "a@mail.example.com", "noreply@anthropic.com", OK_MAIL,
                     "actions/checkout@v7.0.1", "192.0.2.5", "127.0.0.1:80", "10.0.0.0/8",
                     "v1.2.3.4", "1.2.3", "2001:db8::1", "::1", "10:41:26", "255.255.255.0",
                     "00000000-0000-0000-0000-000000000001", "/home/runner/x", "/home/<name>/",
                     "2026-12-29", "std::string"):  # fmt: skip
            self.assertEqual(hits(text), set(), text)


class Repo(unittest.TestCase):
    """Whole runs in a real git repo, as GitHub and as the hook."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name, "r")
        self.dir.mkdir()
        self.event = Path(tmp.name, "event.json")
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GITHUB_", "GIT_", "LEAK"))}  # fmt: skip
        self.env.update(HOME=tmp.name, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        for who in ("AUTHOR", "COMMITTER"):
            self.env.update({f"GIT_{who}_NAME": "alice", f"GIT_{who}_EMAIL": "alice@example.org"})
        self.git("init", "-q", "-b", "main")
        self.commit({"old.txt": "the muxli host\n"})
        self.base = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("switch", "-qc", "work")

    def git(self, *args, **env):
        return subprocess.run(["git", *args], cwd=self.dir, env={**self.env, **env}, check=True,  # noqa: S607
                              capture_output=True, text=True).stdout.strip()  # fmt: skip

    def commit(self, files, message="change", **env):
        for name, content in files.items():
            path = self.dir / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message, **env)

    def scan(self, *args, words=WORDS, stdin="", **env):
        env = {**self.env, "LEAK_WORDS": words, **env}
        r = subprocess.run([sys.executable, SCRIPT, *args], cwd=self.dir, input=stdin, text=True,
                           capture_output=True, env=env)  # fmt: skip
        out = r.stdout + r.stderr
        for secret in ("muxli", "Muxli", "zoe", "frob", "corp.io", "Traceback"):
            self.assertNotIn(secret, out)
        return r.returncode, out

    def ci(self, name="push", words=WORDS, actor="alice", ref="refs/heads/work", before="0" * 40,
           title="t", body=None, head_repo="o/r"):  # fmt: skip
        event = {"repository": {"default_branch": "main", "full_name": "o/r"}}
        head = self.git("rev-parse", "HEAD")
        if name == "push":
            event.update(ref=ref, before=before, after=head)
        else:
            event["pull_request"] = {
                "title": title, "body": body, "base": {"sha": self.base},
                "head": {"ref": "work", "sha": head, "repo": {"full_name": head_repo}},
            }  # fmt: skip
        self.event.write_text(json.dumps(event))
        return self.scan("ci", words=words, GITHUB_ACTIONS="true", GITHUB_ACTOR=actor,
                         GITHUB_EVENT_NAME=name, GITHUB_EVENT_PATH=str(self.event))  # fmt: skip

    def test_clean_and_already_there(self):
        self.commit({"old.txt": "the muxli host, edited\n", "new.txt": "fine\n"})
        code, out = self.ci()
        self.assertEqual(code, 0, out)
        self.assertIn("1 match(es) left alone", out)

    def test_each_place(self):
        cases = {
            "new.txt, line 2": lambda: self.commit({"new.txt": "a\nmuxli\n"}),
            "a file whose name is hidden": lambda: self.commit({"muxli.txt": "a Muxli\n"}),
            "message": lambda: self.commit({}, "for zoe.quux"),
            "author name": lambda: self.commit({}, GIT_AUTHOR_NAME="Muxli"),
            "author email": lambda: self.commit({}, GIT_AUTHOR_EMAIL="a" + AT + "corp.io"),
            "committer email": lambda: self.commit({}, GIT_COMMITTER_EMAIL="a" + AT + "corp.io"),
            "x.bin": lambda: self.commit({"x.bin": b"\0\1 muxli \xff"}),
        }
        for where, make in cases.items():
            with self.subTest(where):
                self.git("reset", "-q", "--hard", self.base)
                make()
                code, out = self.ci()
                self.assertEqual(code, 1, out)
                self.assertIn(where, out)

    def test_removed_again_in_a_later_commit(self):
        self.commit({"new.txt": "muxli\n"})
        self.commit({"new.txt": "x\n"})
        self.assertEqual(self.ci()[0], 1)

    def test_merge(self):
        self.commit({"a.txt": "a\n"})
        self.git("switch", "-q", "main")
        self.commit({"b.txt": "b\n"})
        self.git("merge", "-q", "--no-edit", "work")
        self.assertEqual(self.ci(ref="refs/heads/main", before=self.base)[0], 0)
        # Slipped in while merging, so in neither parent.
        (self.dir / "b.txt").write_text("b\nmuxli\n")
        self.git("commit", "-qa", "--amend", "--no-edit")
        code, out = self.ci(ref="refs/heads/main", before=self.base)
        self.assertEqual(code, 1, out)
        self.assertIn("b.txt, line 2", out)

    def test_branch_and_tag(self):
        self.assertIn("the branch name", self.ci(ref="refs/heads/fix-muxli")[1])
        self.git("tag", "-a", "v1", "-m", "muxli")
        self.assertIn("the tag message", self.ci(ref="refs/tags/v1")[1])

    def test_pull_request(self):
        self.commit({"new.txt": "fine\n"})
        self.assertEqual(self.ci("pull_request")[0], 0)
        self.assertIn("the pull request title", self.ci("pull_request", title="muxli")[1])
        self.assertIn("description, line 2", self.ci("pull_request", body="a\nmuxli")[1])

    def test_missing_list(self):
        self.commit({"new.txt": "x" + AT + "corp.io\n"})
        for args in ({}, {"name": "pull_request"}):
            code, out = self.ci(words=" \n", **args)
            self.assertEqual(code, 2, out)
            self.assertIn("LEAK_WORDS is missing", out)
        for args in ({"name": "pull_request", "head_repo": "fork/r"}, {"actor": "dependabot[bot]"}):
            code, out = self.ci(words="", **args)
            self.assertEqual(code, 1, out)
            self.assertIn("email address", out)

    def test_pre_push(self):
        self.commit({"new.txt": "muxli\n"})
        head = self.git("rev-parse", "HEAD")
        line = f"refs/heads/work {head} refs/heads/work {'0' * 40}\n"
        self.assertEqual(self.scan("pre-push", "origin", stdin=line)[0], 1)
        self.assertEqual(self.scan("pre-push", "origin", stdin=line, words="")[0], 2)
        self.assertEqual(
            self.scan("pre-push", "origin", stdin=line, words="", LEAKSCAN_NO_WORDS="1")[0], 0)
        gone = f"(delete) {'0' * 40} refs/heads/work {head}\n"
        self.assertEqual(self.scan("pre-push", "origin", stdin=gone)[0], 0)

    @unittest.skipUnless(leakscan.shutil.which("gitleaks"), "gitleaks is not installed")
    def test_token(self):
        token = "ghp_" + "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY2zA4"
        self.commit({"cfg/a.py": f"x = 1\nkey = '{token}'\n"})
        code, out = self.ci()
        self.assertEqual(code, 1, out)
        self.assertRegex(out, r"secret \(.*\) in commit \w+, cfg/a.py, line 2")
        self.assertNotIn(token, out)


if __name__ == "__main__":
    unittest.main()
