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

# Schritt 7: Watchdog und Benachrichtigungen (Etappe E4)
V7 = """
-- Einstellungen des Programms als Name und Wert
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Erreichbarkeit von aussen je System: Ping und Ports; Wartung: bis zu diesem Zeitpunkt (UTC) gehen keine Meldungen hinaus
ALTER TABLE systems ADD COLUMN watch_ping INTEGER NOT NULL DEFAULT 0;
ALTER TABLE systems ADD COLUMN watch_ports TEXT NOT NULL DEFAULT '';
ALTER TABLE systems ADD COLUMN maintenance_until TEXT;

CREATE TABLE reach_state (
    system_id  INTEGER PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    data       TEXT NOT NULL DEFAULT '{}'      -- {"ping": true|false|null, "ports": {"22": true}}
);

-- Regeln: Fehlt die Zeile, gilt die Vorgabe aus app/watch.py
CREATE TABLE watch_rules (
    kind     TEXT PRIMARY KEY,
    enabled  INTEGER NOT NULL,
    after    INTEGER NOT NULL,               -- so viele Messungen in Folge muss der Zustand anhalten
    severity TEXT NOT NULL CHECK (severity IN ('warning','critical'))
);

-- Zähler je System und Regel: wie oft in Folge schlecht, wie oft in Folge gut
CREATE TABLE watch_state (
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    key       TEXT NOT NULL DEFAULT '',      -- bei Ports die Nummer
    bad       INTEGER NOT NULL DEFAULT 0,
    good      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (system_id, kind, key)
);

-- Störungen: offen, solange closed_at leer ist. Der Name des Systems steht als Text da, damit die Störung bleibt,
-- auch wenn das System gelöscht ist.
CREATE TABLE incidents (
    id          INTEGER PRIMARY KEY,
    system_id   INTEGER REFERENCES systems(id) ON DELETE SET NULL,
    system_name TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    key         TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    opened_at   TEXT NOT NULL DEFAULT (datetime('now')),
    seen_at     TEXT NOT NULL DEFAULT (datetime('now')),
    closed_at   TEXT,
    notified_at TEXT,                         -- letzte Meldung (für die Wiederholung)
    silent      INTEGER NOT NULL DEFAULT 0    -- während einer Wartung entstanden: keine Meldungen, auch nicht beim Ende
);
CREATE INDEX idx_incidents_open ON incidents(closed_at, system_id);
CREATE INDEX idx_incidents_system ON incidents(system_id);

-- Kanäle für Meldungen. secret (Passwort des Mailservers, Schlüssel bei Gotify) ist mit dem Tresor verschlüsselt.
CREATE TABLE notify_channels (
    id            INTEGER PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('email','gotify')),
    name          TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    only_critical INTEGER NOT NULL DEFAULT 0,
    config        TEXT NOT NULL DEFAULT '{}',
    secret        TEXT NOT NULL DEFAULT '',
    last_ok       TEXT,
    last_error    TEXT NOT NULL DEFAULT ''
);

-- Ausgang: Meldungen, die hinausgehen sollen. Bleibt sent_at leer, wird es wieder versucht (bis tries erschöpft ist).
CREATE TABLE notify_outbox (
    id          INTEGER PRIMARY KEY,
    channel_id  INTEGER NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
    event       TEXT NOT NULL,                -- open, close, repeat
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    next_try    TEXT NOT NULL DEFAULT (datetime('now')),
    tries       INTEGER NOT NULL DEFAULT 0,
    sent_at     TEXT,
    error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_outbox_pending ON notify_outbox(sent_at, next_try);
CREATE INDEX idx_outbox_channel ON notify_outbox(channel_id);
CREATE INDEX idx_outbox_incident ON notify_outbox(incident_id);
"""

# Schritt 8: Linux-Server über SSH lesen (Etappe E7)
V8 = """
-- Stand eines Servers, wie ihn sein Betriebssystem über SSH nennt. data: die letzte gelungene Lesung;
-- updates: ausstehende Updates (seltener gelesen). Der private Schlüssel von Maschinist steht verschlüsselt in settings.
CREATE TABLE host_state (
    system_id  INTEGER PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    ok         INTEGER NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    cause      TEXT NOT NULL DEFAULT '',
    data       TEXT NOT NULL DEFAULT '{}',
    read_at    TEXT,
    updates    TEXT NOT NULL DEFAULT '{}',
    updates_at TEXT
);
"""

V9 = """
-- Update-Pläne: mehrere Server in fester Reihenfolge aktualisieren, auf Knopfdruck oder nach Zeitplan.
-- systems: die Nummern der Systeme in der Reihenfolge des Plans (JSON); days: Wochentage 0 (Montag) bis 6, durch
-- Komma getrennt; start_at: «HH:MM» in der Zeit dieses Rechners; window_min: Länge des Wartungsfensters;
-- last_slot: der Beginn des Fensters, für das der Plan zuletzt ausgelöst wurde – damit er je Fenster nur einmal läuft.
CREATE TABLE update_plans (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    mode       TEXT NOT NULL DEFAULT 'alles',
    systems    TEXT NOT NULL DEFAULT '[]',
    reboot     INTEGER NOT NULL DEFAULT 0,
    keep_going INTEGER NOT NULL DEFAULT 0,
    notify     TEXT NOT NULL DEFAULT 'fehler',
    scheduled  INTEGER NOT NULL DEFAULT 0,
    days       TEXT NOT NULL DEFAULT '',
    start_at   TEXT NOT NULL DEFAULT '',
    window_min INTEGER NOT NULL DEFAULT 120,
    last_slot  TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

V10 = """
-- Stand eines Geräts, wie es ihn über SNMP nennt (zuerst: Synology). data: die letzte gelungene Lesung;
-- inventory: was sich selten ändert (Netzwerkkarten mit ihren Hardware-Adressen, fürs Wecken über das Netz).
CREATE TABLE snmp_state (
    system_id    INTEGER PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    ok           INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT '',
    cause        TEXT NOT NULL DEFAULT '',
    data         TEXT NOT NULL DEFAULT '{}',
    read_at      TEXT,
    inventory    TEXT NOT NULL DEFAULT '{}',
    inventory_at TEXT
);
"""

# Schritt 11: Messwerte zu Ordnern entfernen, die keine Volumes sind. Eine Synology blendet Freigaben unterhalb eines
# Volumes ein zweites Mal ein (etwa für Container); bis 0.14.0 hielt Maschinist jede davon als eigenes Volume fest.
V11 = """
DELETE FROM samples WHERE metric LIKE 'nas:vol:/%/%';
"""

V12 = """
-- Eingriffe, die Maschinist von selbst ausgelöst hat (zuerst: einen fehlgeschlagenen Dienst neu starten). Daran hängt
-- die Obergrenze: je Dienst höchstens einmal in der Stunde und dreimal am Tag. auto_restart: je System einzuschalten.
ALTER TABLE systems ADD COLUMN auto_restart INTEGER NOT NULL DEFAULT 0;
CREATE TABLE auto_actions (
    id        INTEGER PRIMARY KEY,
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    kind      TEXT NOT NULL,
    key       TEXT NOT NULL DEFAULT '',
    at        TEXT NOT NULL DEFAULT (datetime('now')),
    ok        INTEGER,
    detail    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_auto_actions ON auto_actions(system_id, kind, key, at);
"""

V13 = """
-- Anwendungen: Eine Anwendung läuft auf einem System. unit: ihr Dienst bei systemd (leer: keiner); url: die Adresse,
-- unter der sie antworten soll (leer: keine Prüfung), mit erwartetem Text und der Frage, ob das Zertifikat geprüft wird.
-- app_state: der letzte Stand – unit und http als JSON.
CREATE TABLE apps (
    id          INTEGER PRIMARY KEY,
    system_id   INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    unit        TEXT NOT NULL DEFAULT '',
    url         TEXT NOT NULL DEFAULT '',
    expect_text TEXT NOT NULL DEFAULT '',
    verify      INTEGER NOT NULL DEFAULT 1,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_apps_system ON apps(system_id);
CREATE TABLE app_state (
    app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    unit       TEXT NOT NULL DEFAULT '{}',
    unit_error TEXT NOT NULL DEFAULT '',
    http       TEXT NOT NULL DEFAULT '{}'
);
"""

# Jeder Schritt ist SQL-Text oder eine Funktion (conn). Neue Schritte kommen ans Ende; bestehende ändern sich nie.
# Trägt eine Funktion das Merkmal ``rebuilds``, baut sie eine Tabelle neu und läuft ohne Prüfung der Fremdschlüssel;
# geprüft wird vor dem Abschluss.
V14 = """
-- Vorlagen für Anwendungen: Dienst und Adresse mit Platzhaltern in geschweiften Klammern; params beschreibt die
-- Platzhalter, die beim Anwenden als Formular erscheinen – eine Liste aus key, label, default, hint, als JSON.
-- app_name: der Name, den eine Anwendung aus dieser Vorlage bekommt (auch mit Platzhaltern).
CREATE TABLE app_templates (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    app_name    TEXT NOT NULL DEFAULT '',
    unit        TEXT NOT NULL DEFAULT '',
    url         TEXT NOT NULL DEFAULT '',
    expect_text TEXT NOT NULL DEFAULT '',
    verify      INTEGER NOT NULL DEFAULT 1,
    note        TEXT NOT NULL DEFAULT '',
    params      TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    changed_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

V15 = """
-- Anwendungen, zweiter Teil: Konfigurationsdateien und eigene Aktionen. Was davon geht, bestimmt der Server in seinen
-- Listen /etc/maschinist/dateien und /etc/maschinist/aktionen; hier steht nur, was zu welcher Anwendung gehört.
CREATE TABLE app_files (
    id     INTEGER PRIMARY KEY,
    app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    path   TEXT NOT NULL,
    UNIQUE (app_id, path)
);
-- Die Fassungen einer Datei, wie Maschinist sie gesehen oder geschrieben hat. content ist mit dem Schlüssel des Tresors
-- verschlüsselt (Konfigurationsdateien enthalten Passwörter). origin: 'found' (so auf dem Server vorgefunden),
-- 'written' (von username geschrieben), 'restored' (von Maschinist zurückgespielt, weil der Dienst nicht hochkam).
CREATE TABLE app_file_versions (
    id         INTEGER PRIMARY KEY,
    file_id    INTEGER NOT NULL REFERENCES app_files(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    username   TEXT NOT NULL DEFAULT '',
    origin     TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    size       INTEGER NOT NULL,
    content    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_app_file_versions ON app_file_versions(file_id, id);
-- name: wie die Aktion auf dem Server heisst; label: was auf dem Knopf steht
CREATE TABLE app_actions (
    id     INTEGER PRIMARY KEY,
    app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name   TEXT NOT NULL,
    label  TEXT NOT NULL DEFAULT '',
    UNIQUE (app_id, name)
);
-- Was ein Server freigegeben hat, wie zuletzt gelesen – data als JSON: lists, files, actions (Name -> Befehl)
CREATE TABLE app_releases (
    system_id  INTEGER PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    data       TEXT NOT NULL DEFAULT '{}',
    error      TEXT NOT NULL DEFAULT ''
);
-- Eine Vorlage nennt auch die Dateien (Pfade, mit Platzhaltern) und die Aktionen (name, label), als JSON
ALTER TABLE app_templates ADD COLUMN files TEXT NOT NULL DEFAULT '[]';
ALTER TABLE app_templates ADD COLUMN actions TEXT NOT NULL DEFAULT '[]';
"""

V16 = """
-- Updates von Anwendungen: Eine Anwendung nennt die Aktion, die sie aktualisiert, und die, die prüft, ob ein Update
-- bereitsteht (beides Namen ihrer eigenen Aktionen; leer: keine). app_updates hält das Ergebnis der letzten Prüfung
-- fest: available 1 (Update steht bereit), 0 (aktuell) oder NULL (die Prüfung ist gescheitert, detail nennt den Grund).
-- Ein Update-Plan mit apps=1 aktualisiert nach dem Betriebssystem auch die Anwendungen des Servers.
ALTER TABLE apps ADD COLUMN update_action TEXT NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN check_action TEXT NOT NULL DEFAULT '';
CREATE TABLE app_updates (
    app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    available  INTEGER,
    detail     TEXT NOT NULL DEFAULT ''
);
ALTER TABLE update_plans ADD COLUMN apps INTEGER NOT NULL DEFAULT 0;
"""

MIGRATIONS = [V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16]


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


@contextmanager
def read():
    """Verbindung nur zum Lesen, ohne Transaktion: Sie wartet auf niemanden und hält niemanden auf – auch dann nicht,
    wenn dieselbe Anfrage schon eine Verbindung mit Transaktion offen hat."""
    conn = connect()
    try:
        yield conn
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
