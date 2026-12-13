"""Eingriffe, die Maschinist von selbst auslöst – bisher genau einer: einen fehlgeschlagenen Dienst neu starten.

Ab Werk ist das aus; es wird je System eingeschaltet. Und es ist eng begrenzt:

- nur Dienste, die der Server selbst als fehlgeschlagen meldet (das Programm auf dem Server prüft das noch einmal);
- je Dienst höchstens einmal in der Stunde und dreimal in 24 Stunden – ein Dienst, der immer wieder umfällt, braucht
  einen Menschen;
- höchstens drei Dienste je Runde; nie während einer Wartung;
- jeder Versuch steht im Protokoll und geht als Meldung an die Kanäle.

Andere Eingriffe von selbst – einen Server neu starten oder über den BMC zurücksetzen – gibt es bewusst nicht: Fällt
nur das Netz zwischen Maschinist und den Servern aus, sähe es aus, als stünden alle.
"""
from . import audit, config, db, hosts, i18n, notify, ssh, updates, watch

KIND = "service"
PAUSE = 3600                # Sekunden, bis derselbe Dienst wieder drankommt
PER_DAY = 3                 # so oft in 24 Stunden – danach nicht mehr
PER_ROUND = 3               # so viele Dienste je Runde


def _t(key, **kw):
    return i18n.translate(config.DEFAULT_LANG, key, **kw)


def due(conn, system_id, units):
    """Welche dieser Dienste jetzt drankommen dürfen: [(Dienst, wievielter Versuch heute)]."""
    found = []
    for unit in units:
        row = conn.execute(
            "SELECT COUNT(*) AS day, MAX(strftime('%s', at)) AS last, strftime('%s','now') AS now FROM auto_actions "
            "WHERE system_id=? AND kind=? AND key=? AND at > datetime('now', '-1 day')", (system_id, KIND, unit)).fetchone()
        if row["day"] >= PER_DAY or (row["last"] and int(row["now"]) - int(row["last"]) < PAUSE):
            continue
        found.append((unit, row["day"] + 1))
    return found[:PER_ROUND]


def recent(conn, system_id, limit=10):
    return db.all_(conn, "SELECT key, at, ok, detail FROM auto_actions WHERE system_id=? AND kind=? ORDER BY id DESC LIMIT ?",
                   (system_id, KIND, limit))


def services(system_id):
    """Nach einer Abfrage: startet fehlgeschlagene Dienste neu, wenn es für dieses System eingeschaltet ist.
    Gibt [(Dienst, gelungen)] zurück."""
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
        if not entry or not entry["auto_restart"] or not entry["ok"] or not entry["read"] or not entry["can_restart"]:
            return []
        if watch.in_maintenance(conn, system_id):
            return []
        units = [u for u in entry["data"].get("failed", []) if ssh.UNIT.fullmatch(u)]
        wanted = due(conn, system_id, units)
        ids = {}
        for unit, _ in wanted:              # der Versuch zählt, bevor er beginnt: Auch ein Absturz mittendrin wiederholt ihn nicht
            ids[unit] = conn.execute("INSERT INTO auto_actions (system_id, kind, key) VALUES (?,?,?)", (system_id, KIND, unit)).lastrowid
    done, system = [], {"id": entry["id"], "name": entry["name"]}
    for unit, attempt in wanted:            # was ins Netz geht, läuft ohne offene Verbindung zur Datenbank
        try:
            ok, said = updates.restart_unit(system_id, unit)
        except (updates.NotPossible, ssh.SshError) as exc:
            ok, said = False, str(exc) or exc.__class__.__name__
        with db.get() as conn:
            conn.execute("UPDATE auto_actions SET ok=?, detail=? WHERE id=?", (1 if ok else 0, said[:300], ids[unit]))
            audit.record(conn, "host_service_auto", who=None, system=system, ok=ok,
                         detail="{} ({}/{}){}".format(unit, attempt, PER_DAY, ": " + said if said and not ok else ""))
        last = attempt >= PER_DAY
        title = "[{}] {}".format(config.SITE_NAME, _t("heal.msg_ok" if ok else "heal.msg_failed", unit=unit, name=entry["name"]))
        lines = [_t("heal.msg_attempt", n=attempt, max=PER_DAY)]
        if said and not ok:
            lines.append(said)
        if last:
            lines.append(_t("heal.msg_last"))
        notify.announce(title, "\n".join(lines), failed=not ok)
        done.append((unit, ok))
    return done
