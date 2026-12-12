#!/usr/bin/env python3
"""Nachgestelltes «borg» für die Tests: versteht die Aufrufe, die Maschinist macht, und legt Archive als Ordner ab.

Das echte Borg prüft tests/test_sicherung.py::test_mit_echtem_borg – dort, wo es installiert ist (im CI-Ablauf).
Stellschrauben über die Umgebung: FAKE_BORG_FAIL=<Unterbefehl> lässt diesen Aufruf scheitern,
FAKE_BORG_KILL=<Unterbefehl> beendet ihn wie von aussen (Signal).
FAKE_BORG_MODE=none stellt ein unverschlüsseltes Repository nach.
"""
import json
import os
import shutil
import signal
import sys
from pathlib import Path


def fail(text, code=2):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def main():
    args = sys.argv[1:]
    if args == ["--version"]:
        print("borg 1.4.0 (nachgestellt)")
        return
    command, rest = args[0], args[1:]
    if os.environ.get("FAKE_BORG_KILL") == command:
        os.kill(os.getpid(), signal.SIGKILL)
    if os.environ.get("FAKE_BORG_FAIL") == command:
        fail("Traceback (most recent call last):\n  File \"x\", line 1\nConnection closed by remote host. Is borg working on the server?")
    repo = os.environ.get("BORG_REPO", "")
    if not repo.startswith("/"):
        fail("Remote: Host key verification failed.\nConnection closed by remote host. Is borg working on the server?")
    root = Path(repo)
    secret = root / "passphrase"
    if command == "init":
        if secret.exists():
            fail("A repository already exists at {}.".format(repo))
        (root / "archives").mkdir(parents=True)
        secret.write_text(os.environ.get("BORG_PASSPHRASE", ""))
        return
    if not secret.exists():
        fail("Repository {} does not exist.".format(repo))
    if secret.read_text() != os.environ.get("BORG_PASSPHRASE", ""):
        fail("passphrase supplied in BORG_PASSPHRASE is incorrect.")
    archives = root / "archives"
    if command == "info":
        mode = os.environ.get("FAKE_BORG_MODE", "repokey-blake2")
        print(json.dumps({"encryption": {"mode": mode}, "repository": {"location": repo}}))
    elif command == "key":
        print("BORG_KEY nachgestellt\nAAAA")
    elif command == "list":
        names = sorted(p.name for p in archives.iterdir())
        if "--last" in rest:
            names = names[-int(rest[rest.index("--last") + 1]):]
        print(json.dumps({"archives": [{"name": n, "time": n[-17:-7] + "T" + n[-6:-4] + ":" + n[-4:-2] + ":" + n[-2:] + ".000000"}
                                       for n in names]}))
    elif command == "create":
        paths = [a for a in rest if not a.startswith("-") and a not in ("zstd,6",)]
        name, paths = paths[0][2:], paths[1:]
        target = archives / name
        if target.exists():
            fail("Archive {} already exists".format(name))
        size = 0
        for path in paths:
            if not Path(path).exists():
                fail("{}: [Errno 2] No such file or directory".format(path))
            shutil.copytree(path, target / path)
            size += sum(f.stat().st_size for f in (target / path).rglob("*") if f.is_file())
        print(json.dumps({"archive": {"name": name, "stats": {"original_size": size}}}))
    elif command == "prune":
        keep = int(rest[rest.index("--keep-daily") + 1])
        for old in sorted(p for p in archives.iterdir())[:-keep]:
            shutil.rmtree(old)
    elif command == "compact":
        pass
    elif command == "extract":
        name, paths = rest[0][2:], rest[1:]
        source = archives / name
        if not source.is_dir():
            fail("Archive {} does not exist".format(name))
        for path in paths:
            if (source / path).exists():
                shutil.copytree(source / path, Path(path))
    else:
        fail("unbekannter Aufruf: " + command)


main()
