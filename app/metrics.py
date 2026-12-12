"""Messwerte mit Verlauf.

Jede Messung bleibt zwei Tage. Daneben entstehen Mittel über fünf Minuten (einen Monat lang aufbewahrt) und über
eine Stunde (zwei Jahre). So bleibt die Datenbank auch auf einem kleinen Rechner klein, und eine Grafik über ein
Jahr muss nicht eine halbe Million Zeilen lesen.
"""
import time

from . import db, tasks

RAW, FIVE, HOUR = 0, 300, 3600
KEEP = {RAW: 2 * 86400, FIVE: 30 * 86400, HOUR: 730 * 86400}
# Zeiträume der Grafiken: Schlüssel -> (Sekunden, Auflösung)
RANGES = {"6h": (6 * 3600, RAW), "24h": (86400, RAW), "7d": (7 * 86400, FIVE), "30d": (30 * 86400, FIVE), "1y": (365 * 86400, HOUR)}
DEFAULT_RANGE = "24h"
POINTS = 400            # so viele Punkte zeichnet eine Grafik höchstens


def store(conn, system_id, values, at=None):
    """Hält Messwerte fest: {Name: Zahl}. Werte ohne Zahl fallen weg."""
    at = int(time.time() if at is None else at)
    rows = [(system_id, name, RAW, at, float(value)) for name, value in values.items() if value is not None]
    conn.executemany("INSERT OR REPLACE INTO samples (system_id, metric, res, at, value) VALUES (?,?,?,?,?)", rows)
    return len(rows)


def series(conn, system_id, metric, key=DEFAULT_RANGE, now=None):
    """Punkte [(Zeit, Wert)] für eine Grafik über den Zeitraum ``key`` – höchstens ``POINTS``, sonst gemittelt."""
    seconds, res = RANGES.get(key, RANGES[DEFAULT_RANGE])
    now = int(time.time() if now is None else now)
    rows = conn.execute("SELECT at, value FROM samples WHERE system_id=? AND metric=? AND res=? AND at>=? ORDER BY at",
                        (system_id, metric, res, now - seconds)).fetchall()
    points = [(r[0], r[1]) for r in rows]
    if len(points) <= POINTS:
        return points
    width, merged = seconds / POINTS, {}
    for at, value in points:                      # in gleich breite Abschnitte legen und mitteln
        merged.setdefault(int((at - (now - seconds)) // width), []).append((at, value))
    return [(sum(a for a, _ in group) // len(group), sum(v for _, v in group) / len(group)) for _, group in sorted(merged.items())]


def metrics(conn, system_id):
    """Zu welchen Namen es für dieses System Messwerte gibt."""
    return [r[0] for r in conn.execute("SELECT DISTINCT metric FROM samples WHERE system_id=? ORDER BY metric", (system_id,))]


def compact(conn, now=None):
    """Bildet die Mittel nach und löscht, was älter ist als die Aufbewahrung. Darf beliebig oft laufen."""
    now = int(time.time() if now is None else now)
    # Mittel über fünf Minuten aus den Messungen der letzten sechs Stunden, über eine Stunde aus den Fünf-Minuten-Mitteln
    # der letzten drei Tage. Der laufende, noch unvollständige Abschnitt ist dabei; er wird beim nächsten Mal ersetzt.
    for source, target, window in ((RAW, FIVE, 6 * 3600), (FIVE, HOUR, 3 * 86400)):
        conn.execute(
            "INSERT OR REPLACE INTO samples (system_id, metric, res, at, value) "
            "SELECT system_id, metric, ?, (at / ?) * ?, AVG(value) FROM samples WHERE res=? AND at>=? "
            "GROUP BY system_id, metric, at / ?", (target, target, target, source, ((now - window) // target) * target, target))
    removed = 0
    for res, keep in KEEP.items():
        removed += conn.execute("DELETE FROM samples WHERE res=? AND at<?", (res, now - keep)).rowcount
    return removed


@tasks.every(300, "verdichten")
def tick():
    with db.get() as conn:
        compact(conn)
