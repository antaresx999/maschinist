"""Die Übersicht: was alle Module über ein System wissen, auf einer Seite.

Ein System hat bis zu fünf **Quellen** – seinen BMC, sein Betriebssystem über SSH, das Gerät über SNMP, die
Erreichbarkeit (Ping und Ports) und die Anwendungen, die darauf laufen. Jede Quelle hat ihr Urteil und ein paar Werte;
das Urteil des Systems ist das schlechteste davon. Gezeigt wird nur, was der Benutzer auch im Modul sehen dürfte.
Hier wird nichts gemessen: Die Übersicht liest, was die Module zuletzt festgehalten haben.
"""
from . import apps, backup, bmc, db, hosts, modules, nas, plans, reach, watch

# Wie schwer ein Urteil wiegt, und unter welcher der vier Stufen der Übersicht es erscheint
RANK = {"ok": 0, "pending": 1, "unknown": 1, "warning": 2, "critical": 3, "down": 3, "denied": 3, "unconfirmed": 3}
STEPS = ("ok", "pending", "warning", "critical")
SOURCES = ("bmc", "os", "snmp", "reach", "apps")
INCIDENTS = 6               # so viele offene Störungen zeigt die Übersicht; alle stehen unter «Störungen»


def step(level):
    return STEPS[RANK.get(level, 1)]


def _percent(value):
    return "{:.0f}".format(value)


def _bmc(entry, t):
    facts = []
    if RANK.get(entry["level"], 3) < 3 and entry["level"] != "pending":
        if entry["power"] in ("on", "off"):
            facts.append(t("ipmi.power_" + entry["power"]))
        if entry["watts"] is not None:
            facts.append("{} W".format(entry["watts"]))
        hottest = bmc.highlights(entry)["hottest"]
        if hottest:
            facts.append("{:.0f} °C".format(hottest["value"]))
    return {"kind": "bmc", "level": entry["level"], "text": t("ipmi.level_" + entry["level"]), "href": "/ipmi/{}".format(entry["id"]), "facts": facts}


def _os(entry, t):
    facts = list(entry["reasons"])
    if entry["read"]:
        data = entry["data"]
        if data.get("mem") and data["mem"].get("percent") is not None:
            facts.append(t("dash.fact_ram", n=_percent(data["mem"]["percent"])))
        disks = [d for d in data.get("disks") or [] if d.get("percent") is not None]
        if disks:
            facts.append(t("dash.fact_disk", n=_percent(max(d["percent"] for d in disks))))
        if entry["n_open"]:
            facts.append(t("dash.fact_updates", n=entry["n_open"]) + (" ({})".format(t("dash.fact_security", n=entry["n_security"])) if entry["n_security"] else ""))
        if data["os"].get("reboot"):
            facts.append(t("host.reboot"))
    return {"kind": "os", "level": entry["level"], "text": t("host.level_" + entry["level"]), "href": "/systeme/{}".format(entry["id"]), "facts": facts}


def _snmp(entry, t):
    facts = list(entry["reasons"])
    if entry["read"]:
        data = entry["data"]
        temperature = (data.get("status") or {}).get("temperature")
        if temperature is not None:
            facts.append("{} °C".format(temperature))
        volumes = [v for v in data.get("volumes") or [] if v.get("percent") is not None]
        if volumes:
            facts.append(t("dash.fact_volume", n=_percent(max(v["percent"] for v in volumes))))
        if entry["upgrade"]:
            facts.append(t("dash.fact_upgrade"))
    return {"kind": "snmp", "level": entry["level"], "text": t("host.level_" + entry["level"]), "href": "/systeme/geraete/{}".format(entry["id"]), "facts": facts}


def _reach(entry, t):
    closed = sorted(port for port, up in entry["ports"].items() if up is False)
    if not entry["checked_at"]:
        level = "pending"
    elif entry["ping"] is False or closed:
        level = "critical"
    else:
        level = "ok"
    facts = ([t("dash.fact_no_ping")] if entry["ping"] is False else []) + ([t("dash.fact_ports", ports=", ".join(str(p) for p in closed))] if closed else [])
    return {"kind": "reach", "level": level, "text": t("host.level_" + level), "href": "/stoerungen", "facts": facts}


def _apps(entries, t):
    worst = max(entries, key=lambda e: RANK.get(e["level"], 1))
    bad = [e["name"] for e in entries if RANK.get(e["level"], 1) >= 2]
    facts = [t("dash.fact_apps", n=len(entries))] + bad[:4]
    waiting = [e["name"] for e in entries if e.get("update_available") == 1]
    if waiting:
        facts.append(t("dash.fact_app_update", names=", ".join(waiting[:4])))
    href = "/anwendungen/{}".format(entries[0]["id"]) if len(entries) == 1 else "/anwendungen"
    return {"kind": "apps", "level": worst["level"], "text": t("app.level_" + worst["level"]), "href": href, "facts": facts}


def build(conn, user, t):
    """Alles für die Startseite: {"systems", "figures", "incidents", "n_incidents", "upcoming", "backup"}."""
    rights, admin = user["rights"], user["role"] == "admin"
    can = {key: rights.get(key, 0) >= modules.READ for key in ("ipmi", "systeme", "anwendungen")}
    found = {}

    def add(system_id, name, group, source):
        system = found.setdefault(system_id, {"id": system_id, "name": name, "group": "", "sources": []})
        system["group"] = system["group"] or group or ""
        system["sources"].append(source)

    os_rows, app_rows = [], []
    if can["ipmi"]:
        for entry in bmc.overview(conn):
            add(entry["id"], entry["name"], entry["group_name"], _bmc(entry, t))
    if can["systeme"]:
        os_rows = hosts.overview(conn)
        for entry in os_rows:
            add(entry["id"], entry["name"], entry["group_name"], _os(entry, t))
        for entry in nas.overview(conn):
            add(entry["id"], entry["name"], entry["group_name"], _snmp(entry, t))
        for entry in reach.overview(conn):
            add(entry["id"], entry["name"], "", _reach(entry, t))
    if can["anwendungen"]:
        app_rows = apps.overview(conn)
        by_system = {}
        for entry in app_rows:
            by_system.setdefault((entry["system_id"], entry["system_name"]), []).append(entry)
        for (system_id, name), entries in by_system.items():
            add(system_id, name, "", _apps(entries, t))
    if admin:               # ein System ganz ohne Zugang: Nur wer es einrichten kann, sieht es hier
        for row in db.all_(conn, "SELECT s.id, s.name, g.name AS group_name FROM systems s LEFT JOIN system_groups g ON g.id=s.group_id"):
            found.setdefault(row["id"], {"id": row["id"], "name": row["name"], "group": row["group_name"] or "", "sources": []})
    systems = list(found.values())
    for system in systems:
        system["sources"].sort(key=lambda s: SOURCES.index(s["kind"]))
        worst = max((RANK.get(s["level"], 1) for s in system["sources"]), default=1)
        system["step"] = STEPS[worst]
    systems.sort(key=lambda s: (-STEPS.index(s["step"]), s["name"].casefold()))

    allowed = None if admin else {key for key, ok in can.items() if ok}
    n_incidents = watch.count_open(conn, allowed)
    figures = {"systems": len(systems), "ok": sum(1 for s in systems if s["step"] == "ok"),
               "warning": sum(1 for s in systems if s["step"] == "warning"), "critical": sum(1 for s in systems if s["step"] == "critical"),
               "incidents": n_incidents, "show_updates": can["systeme"], "show_apps": can["anwendungen"],
               "updates": sum(e["n_open"] for e in os_rows), "security": sum(e["n_security"] for e in os_rows),
               "reboot": sum(1 for e in os_rows if e["read"] and e["data"]["os"].get("reboot")),
               "apps": len(app_rows), "apps_bad": sum(1 for e in app_rows if RANK.get(e["level"], 1) >= 2)}
    upcoming = []
    if can["systeme"]:
        for plan in plans.plans(conn):
            when = plans.next_run(plan)
            if when:
                upcoming.append({"when": when, "name": plan["name"], "systems": plan["system_names"]})
        upcoming.sort(key=lambda p: p["when"])
    return {"systems": systems, "figures": figures, "incidents": watch.incidents(conn, allowed, limit=INCIDENTS), "n_incidents": n_incidents,
            "upcoming": upcoming[:3], "backup": backup.status(conn) if admin else None}
