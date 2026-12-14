"""Protokoll der Eingriffe: wer, wann, welches System, welche Aktion, mit welchem Ergebnis.

Einträge entstehen nur hier. Die Datenbank weist jede Änderung und jedes Löschen ab (Auslöser in Schritt 2).
"""
from . import db

# Was protokolliert wird; die Bezeichnungen stehen in den Sprachdateien unter ``audit.a_<aktion>``.
ACTIONS = [
    "login", "login_failed", "login_code_failed",
    "password_changed", "totp_on", "totp_off",
    "user_created", "user_saved", "user_password", "user_totp_reset", "user_deleted",
    "group_created", "group_saved", "group_deleted",
    "system_created", "system_saved", "system_deleted",
    "access_saved", "access_deleted", "ssh_trusted",
    "host_lists", "host_update", "host_reboot", "host_hold", "host_unhold", "host_service", "host_service_auto", "wol_sent",
    "app_saved", "app_deleted", "app_action", "app_log", "app_file_read", "app_file_write", "app_custom", "template_saved", "template_deleted", "template_imported",
    "plan_saved", "plan_deleted", "plan_run",
    "bmc_power", "bmc_boot", "bmc_identify", "bmc_rearm", "bmc_fan", "bmc_policy", "bmc_sel_clear",
    "console_open", "console_close", "kvm_open",
    "watch_rules", "watch_limits", "watch_heartbeat", "notify_settings", "channel_saved", "channel_deleted", "channel_test",
    "backup_settings", "backup_host", "backup_init", "backup_run", "backup_secret", "backup_restore",
]
PAGE = 100


def record(conn, action, who=None, system=None, detail="", ok=True, ip=""):
    """Hält einen Eingriff fest. ``who``: Benutzer (dict mit id und username), ein Name oder None für Maschinist
    selbst. ``system``: dict mit id und name oder None."""
    assert action in ACTIONS, action
    if isinstance(who, dict):
        user_id, username = who.get("id"), who.get("username", "")
    else:
        user_id, username = None, str(who or "")
    conn.execute(
        "INSERT INTO audit (user_id, username, ip, system_id, system_name, action, detail, ok) VALUES (?,?,?,?,?,?,?,?)",
        (user_id, username[:80], ip[:60], system["id"] if system else None, system["name"] if system else "",
         action, str(detail)[:500], 1 if ok else 0))


def entries(conn, action="", system_id=None, username="", page=1):
    """Einträge, die neuesten zuerst, in Seiten zu ``PAGE``. Gibt (Zeilen, gibt es weitere?) zurück."""
    where, args = [], []
    if action in ACTIONS:
        where.append("action=?")
        args.append(action)
    if system_id:
        where.append("system_id=?")
        args.append(system_id)
    if username:
        where.append("username=? COLLATE NOCASE")
        args.append(username)
    sql = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ? OFFSET ?"
    rows = db.all_(conn, sql, args + [PAGE + 1, (max(page, 1) - 1) * PAGE])
    return rows[:PAGE], len(rows) > PAGE


def names(conn):
    """Wer und welche Systeme im Protokoll vorkommen – für die Filter."""
    users = [r[0] for r in conn.execute("SELECT DISTINCT username FROM audit WHERE username<>'' ORDER BY username COLLATE NOCASE")]
    systems = db.all_(conn, "SELECT system_id AS id, MAX(system_name) AS name FROM audit WHERE system_id IS NOT NULL "
                            "GROUP BY system_id ORDER BY name COLLATE NOCASE")
    return users, systems
