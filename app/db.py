"""SQLite-Datenbank: Schritte (Migrationen) und Hilfsfunktionen."""
import sqlite3
from collections import Counter
from contextlib import contextmanager

from . import config

# Schritt 1: Benutzer, ihre Rechte je Modul und der zweite Faktor
V1 = """
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin','user')),
    lang          TEXT NOT NULL DEFAULT '',
    active        INTEGER NOT NULL DEFAULT 1,
    -- wird bei jedem Passwortwechsel erhöht; ältere Sitzungen gelten dann nicht mehr
    session_epoch INTEGER NOT NULL DEFAULT 0,
    -- zweiter Faktor: Geheimnis der Authenticator-App, ob er gilt, und der letzte Zeitschritt, der gegolten hat
    totp_secret   TEXT NOT NULL DEFAULT '',
    totp_on       INTEGER NOT NULL DEFAULT 0,
    totp_step     INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    last_login    TEXT
);

-- Fehlt die Zeile, hat der Benutzer keinen Zugriff. 1 = lesen, 2 = schreiben.
CREATE TABLE user_rights (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    module  TEXT NOT NULL,
    level   INTEGER NOT NULL CHECK (level IN (1, 2)),
    PRIMARY KEY (user_id, module)
);

-- Wiederherstellungscodes des zweiten Faktors: nur als Prüfsumme, jeder gilt einmal
CREATE TABLE recovery_codes (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   TEXT
);
CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id);
"""

# Schritt 2: Systeme mit Gruppen und Zugängen, Protokoll der Eingriffe, Aufträge, Verlauf der Sicherungen (Etappe E1)
V2 = """
CREATE TABLE system_groups (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    sort INTEGER NOT NULL DEFAULT 0
);

-- Ein System ist ein Server oder Gerät. Was Maschinist damit tun kann, hängt an seinen Zugängen.
CREATE TABLE systems (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    address    TEXT NOT NULL DEFAULT '',     -- Name oder Adresse des Betriebssystems im Netz
    group_id   INTEGER REFERENCES system_groups(id) ON DELETE SET NULL,
    tags       TEXT NOT NULL DEFAULT '',     -- Stichwörter, durch Komma getrennt
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_systems_group ON systems(group_id);

-- Ein Zugang je Art und System. secret ist mit dem Schlüssel des Tresors verschlüsselt (siehe app/vault.py).
CREATE TABLE accesses (
    id         INTEGER PRIMARY KEY,
    system_id  INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,                -- 'bmc' (IPMI); weitere Arten kommen mit ihren Etappen
    address    TEXT NOT NULL DEFAULT '',
    port       INTEGER,
    username   TEXT NOT NULL DEFAULT '',
    secret     TEXT NOT NULL DEFAULT '',
    options    TEXT NOT NULL DEFAULT '{}',   -- weitere Angaben der Art, als JSON
    changed_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (system_id, kind)
);

-- Protokoll: wer, wann, welches System, welche Aktion, mit welchem Ergebnis. Namen stehen als Text da, damit
-- ein Eintrag bleibt, auch wenn Benutzer oder System gelöscht sind. Zeilen lassen sich weder ändern noch löschen.
CREATE TABLE audit (
    id          INTEGER PRIMARY KEY,
    at          TEXT NOT NULL DEFAULT (datetime('now')),
    user_id     INTEGER,
    username    TEXT NOT NULL DEFAULT '',    -- leer: Maschinist selbst (Zeitplan)
    ip          TEXT NOT NULL DEFAULT '',
    system_id   INTEGER,
    system_name TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    ok          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_audit_system ON audit(system_id);
CREATE INDEX idx_audit_action ON audit(action);
CREATE TRIGGER audit_keeps_rows BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'Das Protokoll ist unveraenderlich'); END;
CREATE TRIGGER audit_keeps_text BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'Das Protokoll ist unveraenderlich'); END;

-- Aufträge: Arbeit, die länger dauert als eine Anfrage. Der Stand steht hier, damit er einen Neustart übersteht.
CREATE TABLE jobs (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL DEFAULT '',
    system_id   INTEGER REFERENCES systems(id) ON DELETE SET NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    state       TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','done','failed','interrupted')),
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    started_at  TEXT,
    finished_at TEXT,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL DEFAULT '',
    log         TEXT NOT NULL DEFAULT '',
    result      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_jobs_state ON jobs(state);
CREATE INDEX idx_jobs_system ON jobs(system_id);
CREATE INDEX idx_jobs_user ON jobs(user_id);

CREATE TABLE backup_runs (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('auto','manual','restore')),
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT,
    ok          INTEGER,                    -- leer, solange der Lauf nicht fertig ist
    archive     TEXT NOT NULL DEFAULT '',
    size        INTEGER,                    -- Grösse des Archivs vor dem Verdichten, in Bytes
    message     TEXT NOT NULL DEFAULT '',
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_backup_runs_user ON backup_runs(user_id);
"""

# Schritt 3: Stand der BMC, Ereignisse der Geräte, Messwerte mit Verlauf (Etappe E2)
V3 = """
-- Der letzte Stand je System: was die jüngste Abfrage des BMC ergeben hat. ok = 0: Der BMC hat nicht geantwortet;
-- data hält dann den letzten bekannten Stand.
CREATE TABLE bmc_state (
    system_id    INTEGER PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    ok           INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT '',
    power        TEXT NOT NULL DEFAULT '',      -- 'on', 'off' oder leer (unbekannt)
    health       TEXT NOT NULL DEFAULT '',      -- 'ok', 'warning', 'critical' oder leer
    watts        INTEGER,                       -- Stromaufnahme, wenn das Gerät sie nennt
    data         TEXT NOT NULL DEFAULT '{}',    -- Sensoren, Gehäuse, Ursachen als JSON
    read_at      TEXT,                          -- wann data zuletzt gelesen wurde
    inventory    TEXT NOT NULL DEFAULT '{}',    -- BMC und Hardware (Typ, Seriennummern) als JSON
    inventory_at TEXT,
    events_at    TEXT
);

-- Ereignisprotokoll des Geräts (SEL). at ist die Uhr des BMC, leer, wenn sie nicht gestellt war.
CREATE TABLE bmc_events (
    id        INTEGER PRIMARY KEY,
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    record    TEXT NOT NULL,
    at        TEXT NOT NULL DEFAULT '',
    sensor    TEXT NOT NULL DEFAULT '',
    event     TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT '',
    seen_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (system_id, record, at, sensor, event, direction)
);

-- Messwerte. res = 0: jede Messung; 300 und 3600: Mittel über fünf Minuten und über eine Stunde.
-- at ist der Zeitpunkt in Sekunden seit 1970 (bei Mitteln der Beginn des Abschnitts).
CREATE TABLE samples (
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    metric    TEXT NOT NULL,
    res       INTEGER NOT NULL,
    at        INTEGER NOT NULL,
    value     REAL NOT NULL,
    PRIMARY KEY (system_id, metric, res, at)
) WITHOUT ROWID;
"""

# Schritt 4: Das Ereignisprotokoll der Geräte neu einlesen. Bis Fassung 0.3.0 verstand der Leser das Datum von
# ipmitool 1.8.19 nicht (MM/TT/JJ); die Einträge standen ohne Zeit da. Die Ereignisse liegen im Gerät – die nächste
# Abfrage holt sie wieder, diesmal mit Zeit.
V4 = """
DELETE FROM bmc_events;
UPDATE bmc_state SET events_at = NULL;
"""

# Schritt 5: Stromaufnahme von 0 Watt entfernen. Geräte ohne Messung im Netzteil antworten mit 0 Watt und dem Vermerk
# «deactivated»; bis hierher hielt Maschinist das als Messwert fest.
V5 = """
DELETE FROM samples WHERE metric = 'ipmi:Stromaufnahme' AND value = 0;
UPDATE bmc_state SET watts = NULL WHERE watts = 0;
"""

# Schritt 6: die Ursache, wenn ein BMC keine Sitzung zulässt ('password', 'user', 'privilege', 'cipher', 'silent' oder leer)
V6 = """
ALTER TABLE bmc_state ADD COLUMN cause TEXT NOT NULL DEFAULT '';
"""

# Jeder Schritt ist SQL-Text oder eine Funktion (conn). Neue Schritte kommen ans Ende; bestehende ändern sich nie.
# Trägt eine Funktion das Merkmal ``rebuilds``, baut sie eine Tabelle neu und läuft ohne Prüfung der Fremdschlüssel;
# geprüft wird vor dem Abschluss.
MIGRATIONS = [V1, V2, V3, V4, V5, V6]


def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextmanager
def get():
    """Verbindung mit Transaktion: alles oder nichts."""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
    except BaseException:
        conn.close()
        raise
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def init():
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        for number, step in enumerate(MIGRATIONS[version:], start=version + 1):
            rebuilds = getattr(step, "rebuilds", False)
            if rebuilds:        # lässt sich nur ausserhalb einer Transaktion umschalten
                conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            try:
                dangling = _dangling(conn) if rebuilds else None
                if callable(step):
                    step(conn)
                else:
                    for statement in _statements(step):
                        conn.execute(statement)
                if rebuilds:        # der Umbau darf keinen Verweis ins Leere zeigen lassen, der vorher gestimmt hat
                    broken = _dangling(conn) - dangling
                    if broken:
                        raise RuntimeError("Schritt {}: {} Verweise zeigen nach dem Umbau ins Leere: {}".format(
                            number, sum(broken.values()), sorted(broken)[:5]))
                conn.execute("PRAGMA user_version = {}".format(number))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                if rebuilds:
                    conn.execute("PRAGMA foreign_keys = ON")
    finally:
        conn.close()


def _dangling(conn):
    """Verweise, die ins Leere zeigen, gezählt je (Tabelle, Zeile, Zieltabelle)."""
    return Counter((r[0], r[1], r[2]) for r in conn.execute("PRAGMA foreign_key_check"))


def _statements(script):
    """Teilt SQL-Text in ganze Anweisungen (Strichpunkte in Texten und Auslösern bleiben heil).

    Jede Anweisung endet am Ende einer Zeile – zwei Anweisungen auf einer Zeile gehen nicht.
    """
    buf = ""
    for line in script.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip():
                yield buf
            buf = ""
    if buf.strip():
        yield buf


def one(conn, sql, args=()):
    row = conn.execute(sql, args).fetchone()
    return dict(row) if row else None


def all_(conn, sql, args=()):
    return [dict(r) for r in conn.execute(sql, args).fetchall()]
