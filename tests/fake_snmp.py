#!/usr/bin/env python3
"""Nachgestelltes «snmpbulkwalk» für die Tests: antwortet wie eine Synology mit eingeschaltetem SNMPv3 – mit
erfundenen Werten, in der Schreibweise, die das echte Programm ohne MIB-Dateien ausgibt.

Wie das echte Programm liest es Benutzer und Passwörter aus der Datei snmp.conf im Ordner SNMPCONFPATH; stehen sie auf
der Befehlszeile oder ist die Datei für andere lesbar, verweigert es den Dienst. Stellschrauben über die Umgebung:
  FAKE_SNMP_DOWN=1      unter der Adresse antwortet niemand (auch bei Adressen, die mit 192.0.2.9 beginnen)
  FAKE_SNMP_DEGRADED=1  ein Speicherpool ist beeinträchtigt, eine Platte abgestürzt
  FAKE_SNMP_FAN=1       ein Gehäuselüfter ist gestört, eine Platte meldet eine Warnung
  FAKE_SNMP_FULL=1      das Volume ist zu 95 % belegt
  FAKE_SNMP_UPGRADE=1   eine neue Fassung des Betriebssystems steht bereit
  FAKE_SNMP_GENERIC=1   das Gerät kennt die Nummern von Synology nicht
  FAKE_SNMP_LOG=<Datei> schreibt jeden Aufruf in diese Datei
"""
import os
import re
import stat
import sys

USER, AUTH, PRIV = "maschinist", "Passwort-Lesen 1", 'Schluessel "Zwei" 2'      # erfunden; was der nachgestellte Dienst erwartet
SYNO = "1.3.6.1.4.1.6574"
MAC1, MAC2, MAC3 = "02 00 5E 00 53 01", "02 00 5E 00 53 02", "0A 00 5E 00 53 77"


def values(env):
    """[(Nummer, Art, Wert)] – alles, was das nachgestellte Gerät kennt."""
    degraded, fan, full = bool(env.get("FAKE_SNMP_DEGRADED")), bool(env.get("FAKE_SNMP_FAN")), bool(env.get("FAKE_SNMP_FULL"))
    rows = [
        ("1.3.6.1.2.1.1.1.0", "STRING", "Linux muster-nas 5.10.55+ #90001 SMP\nmuster x86_64"),
        ("1.3.6.1.2.1.1.3.0", "Timeticks", 123456),
        ("1.3.6.1.2.1.1.5.0", "STRING", "muster-nas"),
        ("1.3.6.1.2.1.25.1.1.0", "Timeticks", 864000000),
        # wie eine Synology mit Open vSwitch: Jede Karte steht ein zweites Mal als «ovs_…» da, dazu eine Brücke ohne Karte
        ("1.3.6.1.2.1.2.2.1.2.1", "STRING", "lo"), ("1.3.6.1.2.1.2.2.1.2.2", "STRING", "eth1"), ("1.3.6.1.2.1.2.2.1.2.3", "STRING", "eth0"),
        ("1.3.6.1.2.1.2.2.1.2.4", "STRING", "ovs-system"), ("1.3.6.1.2.1.2.2.1.2.5", "STRING", "ovs_eth0"), ("1.3.6.1.2.1.2.2.1.2.6", "STRING", "ovs_eth1"),
        ("1.3.6.1.2.1.2.2.1.6.1", "STRING", ""), ("1.3.6.1.2.1.2.2.1.6.2", "Hex", MAC2), ("1.3.6.1.2.1.2.2.1.6.3", "Hex", MAC1),
        ("1.3.6.1.2.1.2.2.1.6.4", "Hex", MAC3), ("1.3.6.1.2.1.2.2.1.6.5", "Hex", MAC1), ("1.3.6.1.2.1.2.2.1.6.6", "Hex", MAC2),
        ("1.3.6.1.2.1.2.2.1.8.1", "INTEGER", 1), ("1.3.6.1.2.1.2.2.1.8.2", "INTEGER", 2), ("1.3.6.1.2.1.2.2.1.8.3", "INTEGER", 1),
        ("1.3.6.1.2.1.2.2.1.8.4", "INTEGER", 2), ("1.3.6.1.2.1.2.2.1.8.5", "INTEGER", 1), ("1.3.6.1.2.1.2.2.1.8.6", "INTEGER", 2),
        # unter dem Volume blendet Synology Ordner ein zweites Mal ein (für Container): dieselbe Grösse, kein eigenes Volume
        ("1.3.6.1.2.1.25.2.3.1.2.31", "OID", ".1.3.6.1.2.1.25.2.1.4"), ("1.3.6.1.2.1.25.2.3.1.2.51", "OID", ".1.3.6.1.2.1.25.2.1.4"),
        ("1.3.6.1.2.1.25.2.3.1.2.52", "OID", ".1.3.6.1.2.1.25.2.1.4"), ("1.3.6.1.2.1.25.2.3.1.2.53", "OID", ".1.3.6.1.2.1.25.2.1.4"),
        ("1.3.6.1.2.1.25.2.3.1.3.31", "STRING", "/"), ("1.3.6.1.2.1.25.2.3.1.3.51", "STRING", "/volume1"),
        ("1.3.6.1.2.1.25.2.3.1.3.52", "STRING", "/volume1/@behaelter"), ("1.3.6.1.2.1.25.2.3.1.3.53", "STRING", "/volume1/@anwendungen/alle_freigaben/ablage"),
        ("1.3.6.1.2.1.25.2.3.1.4.31", "INTEGER", 4096), ("1.3.6.1.2.1.25.2.3.1.4.51", "INTEGER", 4096),
        ("1.3.6.1.2.1.25.2.3.1.4.52", "INTEGER", 4096), ("1.3.6.1.2.1.25.2.3.1.4.53", "INTEGER", 4096),
        ("1.3.6.1.2.1.25.2.3.1.5.31", "INTEGER", 2000000), ("1.3.6.1.2.1.25.2.3.1.5.51", "INTEGER", 1000000000),
        ("1.3.6.1.2.1.25.2.3.1.5.52", "INTEGER", 1000000000), ("1.3.6.1.2.1.25.2.3.1.5.53", "INTEGER", 1000000000),
        ("1.3.6.1.2.1.25.2.3.1.6.31", "INTEGER", 500000), ("1.3.6.1.2.1.25.2.3.1.6.51", "INTEGER", 950000000 if full else 400000000),
        ("1.3.6.1.2.1.25.2.3.1.6.52", "INTEGER", 950000000 if full else 400000000), ("1.3.6.1.2.1.25.2.3.1.6.53", "INTEGER", 950000000 if full else 400000000),
        ("1.3.6.1.4.1.2021.4.3.0", "INTEGER", 4194304), ("1.3.6.1.4.1.2021.4.4.0", "INTEGER", 4194304),
        ("1.3.6.1.4.1.2021.4.5.0", "INTEGER", 33554432), ("1.3.6.1.4.1.2021.4.6.0", "INTEGER", 2097152),
        ("1.3.6.1.4.1.2021.4.14.0", "INTEGER", 1048576), ("1.3.6.1.4.1.2021.4.15.0", "INTEGER", 22020096),
        ("1.3.6.1.4.1.2021.10.1.3.1", "STRING", "0.52"), ("1.3.6.1.4.1.2021.10.1.3.2", "STRING", "0.47"), ("1.3.6.1.4.1.2021.10.1.3.3", "STRING", "0.40"),
        ("1.3.6.1.4.1.2021.11.9.0", "INTEGER", 3), ("1.3.6.1.4.1.2021.11.11.0", "INTEGER", 93),
    ]
    if env.get("FAKE_SNMP_GENERIC"):
        return rows
    rows += [
        (SYNO + ".1.1.0", "INTEGER", 1), (SYNO + ".1.2.0", "INTEGER", 41), (SYNO + ".1.3.0", "INTEGER", 1),
        (SYNO + ".1.4.1.0", "INTEGER", 2 if fan else 1), (SYNO + ".1.4.2.0", "INTEGER", 1),
        (SYNO + ".1.5.1.0", "STRING", "DS-Muster+"), (SYNO + ".1.5.2.0", "STRING", "MUSTER0001"), (SYNO + ".1.5.3.0", "STRING", "DSM 7.3-90001"),
        (SYNO + ".1.5.4.0", "INTEGER", 1 if env.get("FAKE_SNMP_UPGRADE") else 2),
    ]
    for index in range(4):
        status = 5 if degraded and index == 3 else 1
        health = 2 if fan and index == 1 else 1
        rows += [(SYNO + ".2.1.1.2.{}".format(index), "STRING", "Drive {}".format(index + 1)),
                 (SYNO + ".2.1.1.3.{}".format(index), "STRING", "MUSTER-HDD16T          "),
                 (SYNO + ".2.1.1.4.{}".format(index), "STRING", "SATA"),
                 (SYNO + ".2.1.1.5.{}".format(index), "INTEGER", status),
                 (SYNO + ".2.1.1.6.{}".format(index), "INTEGER", 36 + index),
                 (SYNO + ".2.1.1.9.{}".format(index), "Gauge32", 0),
                 (SYNO + ".2.1.1.11.{}".format(index), "INTEGER", -1),
                 (SYNO + ".2.1.1.13.{}".format(index), "INTEGER", health)]
    # eine SSD: Sie nennt ihre restliche Lebensdauer und keine fehlerhaften Sektoren
    rows += [(SYNO + ".2.1.1.2.4", "STRING", "M.2 Drive 1"), (SYNO + ".2.1.1.3.4", "STRING", "MUSTER-NVME800G"), (SYNO + ".2.1.1.4.4", "STRING", "SSD"),
             (SYNO + ".2.1.1.5.4", "INTEGER", 1), (SYNO + ".2.1.1.6.4", "INTEGER", 44), (SYNO + ".2.1.1.9.4", "INTEGER", -1),
             (SYNO + ".2.1.1.11.4", "INTEGER", 75), (SYNO + ".2.1.1.13.4", "INTEGER", 1)]
    # in dieser Tabelle führt Synology das Volume und den Speicherpool, auf dem es liegt
    rows += [(SYNO + ".3.1.1.2.0", "STRING", "Volume 1"), (SYNO + ".3.1.1.3.0", "INTEGER", 1),
             (SYNO + ".3.1.1.4.0", "Counter64", 2457600000000), (SYNO + ".3.1.1.5.0", "Counter64", 4096000000000),
             (SYNO + ".3.1.1.6.0", "INTEGER", 0),
             (SYNO + ".3.1.1.2.1", "STRING", "Storage Pool 1"), (SYNO + ".3.1.1.3.1", "INTEGER", 11 if degraded else 1),
             (SYNO + ".3.1.1.4.1", "Counter64", 2199023255552), (SYNO + ".3.1.1.5.1", "Counter64", 43980465111040),
             (SYNO + ".3.1.1.6.1", "INTEGER", 0)]
    return rows


def render(oid, kind, value, hexa, env):
    if kind == "STRING":
        if value == "":
            text = '""'
        elif hexa:
            text = "Hex-STRING: " + " ".join("{:02X}".format(b) for b in value.encode("utf-8")) + " "
        else:
            text = 'STRING: "{}"'.format(value.replace("\\", "\\\\").replace('"', '\\"'))
    elif kind == "Hex":
        text = "Hex-STRING: " + value + " "
    elif kind == "Timeticks":
        text = str(value)                   # mit -Ot: nur die Zahl
    elif kind == "OID":
        text = "OID: " + value
    else:
        text = "{}: {}".format(kind, value)
    return ".{} = {}".format(oid, text)


def fail(text, code=1):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def settings(folder):
    """Die Angaben aus snmp.conf – wie net-snmp sie liest: Werte in Anführungszeichen, darin \\ als Fluchtzeichen."""
    path = os.path.join(folder or "", "snmp.conf")
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        with open(path, encoding="ascii") as fh:
            text = fh.read()
    except OSError:
        fail("snmpbulkwalk: No securityName specified")
    if mode & 0o077:
        fail("nachgestellt: snmp.conf ist für andere lesbar (Rechte 0{:o})".format(mode))
    found = {}
    for line in text.splitlines():
        name, _, value = line.partition(" ")
        if value.startswith('"') and value.endswith('"'):
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        found[name] = value
    return found


def main():
    args, env = sys.argv[1:], os.environ
    if env.get("FAKE_SNMP_LOG"):
        with open(env["FAKE_SNMP_LOG"], "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")
    if any(a in ("-u", "-A", "-X", "-a", "-x", "-l", "-c") for a in args):
        fail("nachgestellt: Zugangsdaten stehen auf der Befehlszeile")
    if args[:8] != ["-r", "1", "-t", "5", "-On", "-Oe", "-Ot"] + args[7:8] or len(args) not in (9, 10) or env.get("MIBS") != "":
        fail("usage: snmpbulkwalk … (unerwarteter Aufruf)")
    hexa = "-Ox" in args
    where, oid = args[-2], args[-1]
    match = re.fullmatch(r"udp6?:\[?([^\]]+?)\]?:(\d+)", where)
    if not match:
        fail("snmpbulkwalk: Unknown host ({})".format(where))
    address = match.group(1)
    conf = settings(env.get("SNMPCONFPATH"))
    if env.get("FAKE_SNMP_DOWN") or address.startswith("192.0.2.9"):
        fail("snmpbulkwalk: Timeout")
    if conf.get("defVersion") != "3" or conf.get("defSecurityName") != USER:
        fail("snmpbulkwalk: Unknown user name")
    if conf.get("defAuthType") != "SHA" or conf.get("defAuthPassphrase") != AUTH:
        fail("snmpbulkwalk: Authentication failure (incorrect password, community or key)")
    if conf.get("defSecurityLevel") != "authPriv":
        fail("snmpbulkwalk: Unsupported security level")
    if conf.get("defPrivType") != "AES" or conf.get("defPrivPassphrase") != PRIV:
        fail("Timeout: No Response from {}".format(where))
    hits = [row for row in values(env) if row[0] == oid or row[0].startswith(oid + ".")]
    if not hits:
        print(".{} = No Such Object available on this agent at this OID".format(oid))
        return
    order = lambda row: [int(part) for part in row[0].split(".")]          # noqa: E731
    for row in sorted(hits, key=order):
        print(render(row[0], row[1], row[2], hexa, env))


if __name__ == "__main__":
    main()
