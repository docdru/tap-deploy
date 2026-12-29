#!/usr/bin/env python3
"""Look for secrets and personal data in what is about to be, or was just, pushed.

    leakscan.py ci                  in GitHub Actions, reads the event
    leakscan.py pre-push <remote>   as a git pre-push hook
    leakscan.py range <rev-list args>   by hand, e.g. `range main..HEAD`

It checks added lines, file names, commit messages, author fields, branch and tag
names, and pull request titles and descriptions, against:
  1. a private word list (LEAK_WORDS, or ~/.config/leakscan/words.txt),
  2. built-in patterns: email, IP, MAC, phone, UUID, home directory,
  3. gitleaks, for tokens and keys.
Matched text is never printed, because logs of public repos are public.
Exit code: 0 clean, 1 something found, 2 not set up correctly.
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

WORDS_FILE = Path("~/.config/leakscan/words.txt").expanduser()
ALLOW = "leakscan:allow"  # on a line: accept a false alarm there (not for the word list)
MIN_WORD = 3
MAX_BLOB = 20_000_000


class SetupError(Exception):
    """The scan can't do its job. The message must be safe to print."""


# --- word list -------------------------------------------------------------

UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue"})
CAMEL = re.compile(r"(?<=[a-zß-ÿ])(?=[A-ZÀ-Þ])")


def norm(text):
    return unicodedata.normalize("NFKC", text).casefold()


def plain(text):
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def word_regex(entry):
    """Whole words, any case. `*` at either end also matches inside longer words."""
    core = norm(entry.strip("*").strip())
    digits = re.sub(r"\D", "", core)
    if len(digits) >= 7 and re.fullmatch(r"\+?[\d\s()./-]+", core) and not is_ip(core):
        body = r"[\s()./-]{0,3}".join(digits)  # phone number, however it is spaced
    else:
        forms = {core, core.translate(UMLAUTS), plain(core)}
        body = "|".join(
            r"[\s._-]{0,3}".join(re.escape(p) for p in form.split()) for form in sorted(forms)
        )
    letter = r"[^\W\d_]"
    before = after = ""
    if not entry.startswith("*"):
        before = r"(?<!\d)" if core[0].isdigit() else rf"(?<!{letter})"
    if not entry.endswith("*"):
        after = r"(?!\d)" if core[-1].isdigit() else rf"(?!{letter})"
    return re.compile(f"{before}(?:{body}){after}")


def load_words(text):
    """Returns (regexes, line numbers that were too short to use)."""
    words, short = [], []
    for number, line in enumerate(text.splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if len(entry.strip("*").strip()) < MIN_WORD:
            short.append(number)
        else:
            words.append(word_regex(entry))
    return words, short


# --- built-in patterns -----------------------------------------------------

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
RANGES = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
KNOWN_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "172.17.0.1"}
HOME_OK = {
    "user", "username", "name", "you", "me", "runner", "alice", "bob", "git", "app", "node",
    "ubuntu", "debian", "shared", "linuxbrew",
}  # fmt: skip
MAIL_OK = re.compile(
    r"(^|[@.])example\.(com|org|net)$|\.(example|invalid|test|localhost)$"
    r"|@users\.noreply\.github\.com$|^(noreply|no-reply)@|^git@"
    r"|\.(service|timer|socket|mount)$"
)


def bad_ipv4(m):
    try:
        ip = ipaddress.ip_address(m[1])
    except ValueError:
        return False
    if m[0] in RANGES or m[1] in KNOWN_IPS or any(ip in net for net in DOC_NETS):
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
                or ip.is_reserved or m[1].startswith("0."))


def bad_ipv6(m):
    if m[0].count(":") < 3:
        return False
    try:
        ip = ipaddress.ip_address(m[0])
    except ValueError:
        return False
    return ip.is_global or ip in ipaddress.ip_network("fc00::/7")


PATTERNS = [
    ("email address", re.compile(r"[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])", re.I),
     lambda m: not MAIL_OK.search(m[0].lower())),
    ("IP address", re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?!\.?\d)"),
     bad_ipv4),
    ("IP address", re.compile(r"(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,7}(?![\w:])", re.I),
     bad_ipv6),
    ("MAC address", re.compile(r"(?<![\w:-])[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}(?![\w:-])", re.I),
     lambda m: not m[0].lower().startswith(("00:00", "ff:ff", "aa:bb", "02:42"))),
    ("phone number", re.compile(r"(?<![\w+])\+[1-9]\d(?:[ ().-]{0,2}\d){7,12}(?!\d)"),
     lambda m: not re.search(r"555|0000", re.sub(r"\D", "", m[0]))),
    ("UUID", re.compile(r"(?<![\w-])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\w-])", re.I),
     lambda m: len(set(m[0].lower()) - {"-"}) > 4),
    ("home directory", re.compile(r"(?<![\w.])/(?:Users|home)/([A-Za-z][\w.-]*)"),
     lambda m: m[1].lower() not in HOME_OK),
]  # fmt: skip


# --- what gets scanned -----------------------------------------------------


class Item:
    def __init__(self, place, text, base="", binary=False, path=None):
        self.place = place  # printed, so never put unchecked text in it
        self.text = text
        self.base = base  # earlier versions of the file: what they hold is not new
        self.binary = binary
        self.path = path


def git(*args, ok=(0,)):
    r = subprocess.run(["git", *args], capture_output=True)  # noqa: S607
    if r.returncode not in ok:
        raise SetupError(f"git {args[0]} failed (exit {r.returncode})")
    return r.stdout


def gittext(*args):
    return git(*args).decode("utf-8", "replace")


def exists(sha):
    r = subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"],  # noqa: S607
                       capture_output=True)  # fmt: skip
    return r.returncode == 0


def blob(sha, mode):
    if set(sha) == {"0"} or mode == "160000":  # no such file, or a submodule
        return b""
    if int(git("cat-file", "-s", sha)) > MAX_BLOB:
        raise SetupError("a file is over 20 MB, too large to scan")
    return git("cat-file", "blob", sha)


def changes(commit, parent):
    """path -> (old blob, new blob, old path) for one commit against one parent."""
    trees = [parent, commit] if parent else ["--root", commit]
    out = gittext("diff-tree", "-r", "-M", "-z", "--raw", "--no-commit-id", "--no-abbrev", *trees)
    parts, result = iter(out.split("\0")), {}
    for meta in parts:
        if not meta:
            continue
        old_mode, new_mode, old, new, status = meta.lstrip(":").split()
        old_path = new_path = next(parts)
        if status[0] in "RC":
            new_path = next(parts)
        if status[0] != "D":
            result[new_path] = ((old, old_mode), (new, new_mode), old_path)
    return result


def file_items(commit, parents):
    short = commit[:9]
    per_parent = [changes(commit, p) for p in parents or [None]]
    # In a merge, only files that differ from every parent hold anything new.
    for path in sorted(set.intersection(*(set(c) for c in per_parent))):
        new = blob(*per_parent[0][path][1])
        olds = [blob(*c[path][0]) for c in per_parent]
        if any(path != c[path][2] or not int(c[path][0][1]) for c in per_parent):
            yield Item(f"commit {short}, a file name", path)
        base = "\n".join(o.decode("utf-8", "ignore") for o in olds)
        binary = b"\0" in new[:8000]
        text = new.decode("utf-8", "ignore" if binary else "replace")
        if not binary:
            # Blank the lines that were there before, so line numbers stay right.
            seen = set(base.split("\n"))
            text = "\n".join("" if line in seen else line for line in text.split("\n"))
        yield Item(f"commit {short}", text, base, binary, path)


def commit_items(revs):
    out = gittext("rev-list", "--reverse", "--parents", *revs, "--")
    for line in out.splitlines():
        commit, *parents = line.split()
        info = gittext("show", "-s", "--no-show-signature", "--format=%an%n%ae%n%cn%n%ce%n%B",
                       commit).split("\n", 4)  # fmt: skip
        labels = ("author name", "author email", "committer name", "committer email", "message")
        for label, text in zip(labels, info):  # noqa: B905 (Python 3.9 on macOS)
            yield Item(f"commit {commit[:9]}, {label}", text)
        yield from file_items(commit, parents)


def ref_items(ref):
    kind = "tag" if ref.startswith("refs/tags/") else "branch"
    yield Item(f"the {kind} name", ref.split("/", 2)[-1])


def tag_items(name):
    if git("cat-file", "-t", name).strip() == b"tag":
        yield Item("the tag message or tagger", gittext("cat-file", "tag", name))


# --- scanning --------------------------------------------------------------


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_text(text, words, binary=False):
    """Yields (what, key, line). Equal keys mean the same finding."""
    for i, regex in enumerate(words):
        for version in (norm(text), norm(CAMEL.sub("_", text))):
            m = regex.search(version)
            if m:
                yield "private word list", ("word", i), line_of(version, m.start())
                break
    if binary:
        return
    for number, line in enumerate(text.split("\n"), 1):
        if ALLOW in line:
            continue
        for what, regex, bad in PATTERNS:
            for m in regex.finditer(line):
                if bad(m):
                    yield what, (what, m[0].lower()), number


def gitleaks(items):
    """Yields (what, item, line)."""
    exe = shutil.which("gitleaks")
    if not exe or not items:
        return
    with tempfile.TemporaryDirectory() as tmp:
        for i, item in enumerate(items):
            if not item.binary:
                folder = Path(tmp, "scan", str(i))
                folder.mkdir(parents=True)
                name = re.sub(r"[^\w.-]", "_", (item.path or "text").rsplit("/", 1)[-1])[-100:]
                (folder / name).write_text(item.text, encoding="utf-8")
        report = Path(tmp, "report.json")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
        r = subprocess.run(
            [exe, "dir", "scan", "--redact", "--no-banner", "--ignore-gitleaks-allow",
             "--log-level", "fatal", "--exit-code", "9",
             "--report-format", "json", "--report-path", str(report)],
            cwd=tmp, env=env, capture_output=True,
        )  # fmt: skip
        if r.returncode not in (0, 9) or not report.exists():
            raise SetupError(f"gitleaks failed (exit {r.returncode})")
        for hit in json.loads(report.read_text() or "[]") or []:
            item = items[int(Path(hit["File"]).parts[1])]
            line = hit["StartLine"]
            if ALLOW not in item.text.split("\n")[line - 1]:
                yield f"secret ({hit['RuleID']})", item, line


def place(item, line, words):
    if item.path is None:
        return f"{item.place}, line {line}" if "\n" in item.text.strip() else item.place
    # Hide a path that is itself a hit, or that could fake a log command.
    safe = item.path.isprintable() and not any(True for _ in scan_text(item.path, words))
    where = item.path if safe else "a file whose name is hidden"
    return f"{item.place}, {where}" + ("" if item.binary else f", line {line}")


def scan(items, words):
    """Returns (sorted findings, number of old hits that were left alone)."""
    items = [i for i in items if i.text.strip()]
    found, old = set(), 0
    for item in items:
        hits = list(scan_text(item.text, words, item.binary))
        known = {k for _, k, _ in scan_text(item.base, words)} if hits and item.base else set()
        for what, key, line in hits:
            if key in known:
                old += 1
            else:
                found.add((place(item, line, words), what))
    for what, item, line in gitleaks(items):
        found.add((place(item, line, words), what))
    return sorted(found), old


# --- ways to run it --------------------------------------------------------


def ci_items(event_name, event):
    default = "refs/remotes/origin/" + event["repository"]["default_branch"]
    if event_name == "pull_request":
        pr = event["pull_request"]
        yield Item("the pull request title", pr["title"])
        yield Item("the pull request description", pr["body"] or "")
        yield Item("the branch name", pr["head"]["ref"])
        yield from commit_items([pr["head"]["sha"], "--not", pr["base"]["sha"]])
        return
    ref, before, after = event["ref"], event["before"], event["after"]
    yield from ref_items(ref)
    if ref.startswith("refs/tags/"):
        yield from tag_items(ref)
    known = []
    if set(before) != {"0"} and exists(before):
        known.append(before)
    if ref != "refs/heads/" + event["repository"]["default_branch"] and exists(default):
        known.append(default)
    yield from commit_items([after, "--not", *known])


def push_items(remote, lines):
    for line in lines:
        _, local, ref, theirs = line.split()
        if set(local) == {"0"}:  # deleting
            continue
        yield from ref_items(ref)
        if ref.startswith("refs/tags/"):
            yield from tag_items(local)
        known = [theirs] if set(theirs) != {"0"} and exists(theirs) else []
        yield from commit_items([local, "--not", *known, f"--remotes={remote}"])


def outside(event_name, event):
    """Runs that GitHub gives no secrets to: pull requests from forks, and Dependabot."""
    if os.environ.get("GITHUB_ACTOR") == "dependabot[bot]":
        return True
    if event_name != "pull_request":
        return False
    head = event["pull_request"]["head"]["repo"]
    return not head or head["full_name"] != event["repository"]["full_name"]


def say(level, text):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{level}::{text}")
    else:
        print(f"leakscan {level}: {text}", file=sys.stderr)


def get_words(may_skip):
    text = os.environ.get("LEAK_WORDS", "")
    if not text.strip() and not os.environ.get("GITHUB_ACTIONS") and WORDS_FILE.exists():
        text = WORDS_FILE.read_text(encoding="utf-8")
    words, short = load_words(text)
    if short:
        say("warning", f"Word list lines too short to use (under {MIN_WORD} characters): "
            + ", ".join(map(str, short)))  # fmt: skip
    if words:
        print(f"Word list: {len(words)} entries.")
    elif may_skip:
        say("warning", "Scanning without the private word list, only with the general patterns.")
    elif os.environ.get("GITHUB_ACTIONS"):
        raise SetupError(
            "The secret LEAK_WORDS is missing or empty, so personal data can't be recognised. "
            "Add it under Settings > Secrets and variables > Actions, then re-run this job."
        )
    else:
        raise SetupError(
            f"No word list at {WORDS_FILE}. See .github/leakscan/README.md, or set "
            "LEAKSCAN_NO_WORDS=1 to scan with the general patterns only."
        )
    return words


def run(argv):
    mode = argv[0] if argv else ""
    may_skip = bool(os.environ.get("LEAKSCAN_NO_WORDS")) and mode != "ci"
    if mode == "ci":
        name = os.environ["GITHUB_EVENT_NAME"]
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        may_skip = outside(name, event)
        items = ci_items(name, event)
    elif mode == "pre-push" and len(argv) > 1:
        items = push_items(argv[1], sys.stdin.read().splitlines())
    elif mode == "range" and len(argv) > 1:
        items = commit_items(argv[1:])
    else:
        print(__doc__)
        return 2
    if not shutil.which("gitleaks"):
        if mode == "ci":
            raise SetupError("gitleaks is not installed")
        say("warning", "gitleaks is not installed, so tokens and keys are not checked "
            "(brew install gitleaks).")  # fmt: skip
    words = get_words(may_skip)
    items = list(items)
    found, old = scan(items, words)
    if old:
        print(f"{old} match(es) left alone: the same file already held them before.")
    for where, what in found:
        say("error", f"Possible leak: {what} in {where}")
    if not found:
        print(f"Nothing found in {len(items)} items.")
        return 0
    print("\nThe matched text is not shown on purpose. Look at the places above yourself.")
    if mode == "ci":
        print("It is already on GitHub. If it is a password, token or key, replace it now.\n"
              "A new commit on top does not remove it from the history.")  # fmt: skip
    print(f"False alarm? Put {ALLOW} on that line. This does not work for the word list.")
    return 1


def main():
    try:
        return run(sys.argv[1:])
    except SetupError as e:
        say("error", str(e))
    except Exception as e:  # the message or traceback could hold scanned text
        tb = e.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        say("error", f"leakscan crashed: {type(e).__name__} at line {tb.tb_lineno}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
