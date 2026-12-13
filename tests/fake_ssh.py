#!/usr/bin/env python3
"""Nachgestelltes «ssh» und «ssh-keyscan» für die Tests: antwortet wie ein Linux-Server, auf dem das Programm
«maschinist-lesen» eingerichtet ist – mit erfundenen Werten.

Als «ssh-keyscan» läuft es, wenn es unter einem Namen aufgerufen wird, der auf «keyscan.py» endet.
Wie das echte ssh prüft es, dass die Schlüsseldatei nur dem Aufrufer gehört und dass der Schlüssel des Servers in der
übergebenen Datei steht. Stellschrauben über die Umgebung:
  FAKE_SSH_DOWN=1      unter der Adresse antwortet niemand (auch bei Adressen, die mit 192.0.2.9 beginnen)
  FAKE_SSH_DENIED=1    der Server nimmt den Schlüssel nicht an (auch beim Benutzer «fremd»)
  FAKE_SSH_NEWKEY=1    der Server zeigt einen anderen Schlüssel als bisher (neu aufgesetzt)
  FAKE_SSH_NOSCRIPT=1  der Schlüssel ist nicht an «maschinist-lesen» gebunden: Es antwortet eine gewöhnliche Shell
  FAKE_SSH_CUT=1       die Antwort bricht mittendrin ab
  FAKE_SSH_FULL=1      eine Platte ist fast voll
  FAKE_SSH_FAILED=1    ein Dienst ist fehlgeschlagen, ein Neustart steht aus
  FAKE_SSH_NOAPT=1     der Server hat keinen Paketverwalter, den Maschinist kennt
  FAKE_SSH_OLD=1       auf dem Server liegt noch die erste Fassung von «maschinist-lesen» (ohne ZFS-Pools)
  FAKE_SSH_LOG=<Datei> schreibt jeden Aufruf in diese Datei
"""
import base64
import os
import stat
import sys


def _key(seed):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes((seed * 7 + n * 13) % 256 for n in range(32))
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


HOST_KEY, NEW_KEY = _key(1), _key(2)        # erfundene Schlüssel des Servers: der bisherige und der nach dem Neuaufsetzen
ALIAS = "maschinist-ziel"

READ = """maschinist-lesen 2 lesen
[os]
name=Debian GNU/Linux 13 (trixie)
id=debian
kernel=6.12.48+muster-amd64
arch=x86_64
hostname=muster1
uptime=1040220
cpus=8
reboot={reboot}
[load]
1=0.42
5=0.37
15=0.30
[cpu]
busy=63
[mem]
MemTotal=32768000
MemAvailable=24576000
SwapTotal=4096000
SwapFree=4096000
[disk]
/dev/sda2|ext4|102400000|40960000|56320000|/
/dev/sda1|vfat|524288|8192|516096|/boot/efi
/dev/mapper/daten|xfs|1048576000|{used}|{free}|/srv
tank/ablage|zfs|2097152000|419430400|1677721600|/mnt/ablage mit leerzeichen
tank|zpool|3865470566|2319282340|1546188226|tank
[failed]
{failed}[ende]
"""

UPDATES = """maschinist-lesen 1 updates
[updates]
manager=apt
lists=1797000000
[packages]
libmuster3/stable-security 3.0.17-1~deb13u2 amd64 [upgradable from: 3.0.17-1~deb13u1]
muster-werkzeug/stable 2.41-5 amd64 [upgradable from: 2.41-4]
linux-image-muster/stable-security,stable-updates 6.12.57-1 amd64 [upgradable from: 6.12.48-1]
neues-paket/stable 1.0-1 all
[ende]
"""


def fail(text, code=255):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def log(args):
    path = os.environ.get("FAKE_SSH_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")


def keyscan(args):
    log(["ssh-keyscan"] + args)
    address = args[-1]
    if os.environ.get("FAKE_SSH_DOWN") or address.startswith("192.0.2.9"):
        sys.exit(1)
    key = NEW_KEY if os.environ.get("FAKE_SSH_NEWKEY") else HOST_KEY
    print("# {}:22 SSH-2.0-OpenSSH_10.0 nachgestellt".format(address))
    print("{} ssh-rsa {}".format(address, base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + bytes(60)).decode("ascii")))
    print("{} {}".format(address, key))


def main():
    args = sys.argv[1:]
    if sys.argv[0].endswith("keyscan.py"):
        return keyscan(args)
    log(["ssh"] + args)
    options, flags, rest = {}, set(), []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            rest = args[index + 1:]
            break
        if arg == "-T":
            flags.add(arg)
            index += 1
        elif arg == "-o":
            name, _, value = args[index + 1].partition("=")
            options[name] = value
            index += 2
        else:
            options[arg] = args[index + 1]
            index += 2
    if len(rest) != 2 or "-T" not in flags or options.get("-F") != "/dev/null" or options.get("BatchMode") != "yes":
        fail("usage: ssh … (unerwarteter Aufruf)")
    address, verb = rest
    target = "{} port {}".format(address, options.get("-p", "22"))
    if os.environ.get("FAKE_SSH_DOWN") or address.startswith("192.0.2.9"):
        fail("ssh: connect to host {}: Connection refused".format(target))
    # wie das echte ssh: Die Schlüsseldatei darf niemand sonst lesen können
    key_file = options.get("-i", "")
    try:
        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        with open(key_file, encoding="ascii") as fh:
            private = fh.read()
    except OSError:
        fail("Warning: Identity file {} not accessible: No such file or directory.".format(key_file))
    if mode & 0o077:
        fail("Permissions 0{:o} for '{}' are too open.\nLoad key: bad permissions".format(mode, key_file))
    if "BEGIN OPENSSH PRIVATE KEY" not in private:
        fail("Load key \"{}\": invalid format".format(key_file))
    # der Schlüssel des Servers muss bestätigt sein
    key = NEW_KEY if os.environ.get("FAKE_SSH_NEWKEY") else HOST_KEY
    try:
        with open(options.get("UserKnownHostsFile", ""), encoding="ascii") as fh:
            known = fh.read().splitlines()
    except OSError:
        known = []
    if options.get("StrictHostKeyChecking") != "yes" or options.get("HostKeyAlias") != ALIAS:
        fail("usage: ssh … (ohne Prüfung des Schlüssels)")
    if "{} {}".format(ALIAS, key) not in known:
        if any(line.startswith(ALIAS + " ") for line in known):
            fail("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                 "Host key verification failed.")
        fail("No ED25519 host key is known for {} and you have requested strict checking.\nHost key verification failed.".format(ALIAS))
    if os.environ.get("FAKE_SSH_DENIED") or options.get("-l") == "fremd":
        fail("{}@{}: Permission denied (publickey).".format(options.get("-l"), address))
    if os.environ.get("FAKE_SSH_NOSCRIPT"):
        fail("sh: 1: {}: not found".format(verb), 127)
    if verb not in ("lesen", "updates"):
        fail("maschinist-lesen: Dieser Auftrag ist nicht erlaubt.", 64)
    if verb == "updates":
        text = UPDATES.split("[packages]")[0].replace("manager=apt", "manager=") + "[ende]\n" if os.environ.get("FAKE_SSH_NOAPT") else UPDATES
    else:
        full, bad = bool(os.environ.get("FAKE_SSH_FULL")), bool(os.environ.get("FAKE_SSH_FAILED"))
        text = READ.format(used=1027604480 if full else 314572800, free=20971520 if full else 734003200,
                           failed="muster-dienst.service\n" if bad else "", reboot=1 if bad else 0)
    if os.environ.get("FAKE_SSH_OLD"):
        text = text.replace("maschinist-lesen 2 ", "maschinist-lesen 1 ").replace("tank|zpool|3865470566|2319282340|1546188226|tank\n", "")
    if os.environ.get("FAKE_SSH_CUT"):
        text = text[:len(text) // 2]
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
