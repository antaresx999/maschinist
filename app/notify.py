"""Benachrichtigungen: Störungen und ihr Ende gehen an die eingerichteten Kanäle – E-Mail und Gotify.

Eine Meldung wird nicht sofort gesendet, sondern in den Ausgang gelegt (``queue``). Der Zeitgeber leert ihn
(``flush``): Scheitert das Senden, bleibt die Meldung liegen und wird später noch einmal versucht. So geht keine
Meldung verloren, nur weil der Mailserver gerade nicht antwortet, und das Erkennen einer Störung wartet nie auf
das Senden.

Passwort des Mailservers und Schlüssel bei Gotify liegen verschlüsselt im Tresor und verlassen dieses Modul nur
zum Senden.
"""
import json
import logging
import re
import smtplib
import ssl
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import config, db, i18n, tasks, vault

log = logging.getLogger("maschinist.notify")

KINDS = ("email", "gotify")
SECURITY = {"starttls": 587, "ssl": 465, "none": 25}       # Art der Verbindung zum Mailserver -> üblicher Port
MAX_TRIES = 6
BACKOFF = (60, 300, 900, 3600, 3 * 3600)                    # Sekunden bis zum nächsten Versuch
TIMEOUT = 20
EVENTS = ("open", "close", "repeat")


class Invalid(ValueError):
    def __init__(self, key, **kw):
        super().__init__(key)
        self.key, self.kw = key, kw


class NotifyError(RuntimeError):
    """Das Senden ist gescheitert; der Text nennt den Grund in den Worten des Dienstes."""


# --------------------------------------------------------------------------- #
# Einstellungen
# --------------------------------------------------------------------------- #

DEFAULTS = {"quiet_from": "", "quiet_to": "", "repeat_hours": "0", "base_url": ""}


def settings(conn):
    found = dict(DEFAULTS)
    for row in conn.execute("SELECT key, value FROM settings WHERE key LIKE 'notify.%'"):
        found[row["key"][7:]] = row["value"]
    return found


def save_settings(conn, form):
    """Ruhezeit (zwei Stunden 0–23 oder beide leer), Wiederholung in Stunden, Adresse von Maschinist für den Link."""
    def hour(name):
        text = str(form.get(name) or "").strip()
        if not text:
            return ""
        if not text.isdigit() or not 0 <= int(text) <= 23:
            raise Invalid("ntf.err_hour")
        return str(int(text))

    quiet_from, quiet_to = hour("quiet_from"), hour("quiet_to")
    if bool(quiet_from) != bool(quiet_to):
        raise Invalid("ntf.err_quiet")
    repeat = str(form.get("repeat_hours") or "0").strip()
    if not repeat.isdigit() or int(repeat) > 168:
        raise Invalid("ntf.err_repeat")
    base = str(form.get("base_url") or "").strip().rstrip("/")
    if base and not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", base):
        raise Invalid("ntf.err_base_url")
    for key, value in (("quiet_from", quiet_from), ("quiet_to", quiet_to), ("repeat_hours", str(int(repeat))), ("base_url", base)):
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", ("notify." + key, value))


def quiet(conn, now=None):
    """Ist gerade Ruhezeit? Dann gehen nur kritische Meldungen hinaus."""
    st = settings(conn)
    if not st["quiet_from"] or not st["quiet_to"]:
        return False
    start, end, hour = int(st["quiet_from"]), int(st["quiet_to"]), (now or datetime.now()).hour
    return start <= hour < end if start < end else hour >= start or hour < end       # auch über Mitternacht


# --------------------------------------------------------------------------- #
# Kanäle
# --------------------------------------------------------------------------- #

def channels(conn):
    rows = db.all_(conn, "SELECT c.*, (SELECT COUNT(*) FROM notify_outbox o WHERE o.channel_id=c.id AND o.sent_at IS NULL "
                         "AND o.tries < ?) AS waiting FROM notify_channels c ORDER BY c.name COLLATE NOCASE", (MAX_TRIES,))
    for row in rows:
        row["config"] = json.loads(row["config"] or "{}")
        row["has_secret"] = bool(row.pop("secret"))
    return rows


def channel(conn, channel_id):
    return next((c for c in channels(conn) if c["id"] == channel_id), None)


def _purpose(channel_id):
    return "channel:{}".format(channel_id)


def save_channel(conn, channel_id, kind, form):
    """Legt einen Kanal an (``channel_id`` None) oder ändert ihn. Ein leeres Geheimnis lässt das gespeicherte stehen."""
    if kind not in KINDS:
        raise Invalid("ntf.err_kind")
    name = " ".join(str(form.get("name") or "").split())
    if not name or len(name) > 60:
        raise Invalid("ntf.err_name")
    if kind == "email":
        host = str(form.get("host") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?", host):
            raise Invalid("ntf.err_host")
        security = form.get("security") if form.get("security") in SECURITY else "starttls"
        port = str(form.get("port") or "").strip() or str(SECURITY[security])
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise Invalid("sys.err_port")
        sender = str(form.get("sender") or "").strip()
        recipients = [r.strip() for r in re.split(r"[,;\s]+", str(form.get("recipients") or "")) if r.strip()]
        address = re.compile(r"[^@\s<>,;]+@[^@\s<>,;]+")
        if not address.fullmatch(sender) or not recipients or len(recipients) > 10 or not all(address.fullmatch(r) for r in recipients):
            raise Invalid("ntf.err_address")
        cfg = {"host": host, "port": int(port), "security": security, "username": str(form.get("username") or "").strip()[:200],
               "sender": sender, "recipients": recipients}
    else:
        url = str(form.get("url") or "").strip().rstrip("/")
        if not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", url):
            raise Invalid("ntf.err_url")
        cfg = {"url": url, "verify": form.get("verify") == "1"}
    secret = str(form.get("secret") or "")
    if len(secret) > 500:
        raise Invalid("ntf.err_secret")
    values = (name, 1 if form.get("enabled") == "1" else 0, 1 if form.get("only_critical") == "1" else 0, json.dumps(cfg))
    if channel_id is None:
        if kind == "gotify" and not secret:
            raise Invalid("ntf.err_token")
        channel_id = conn.execute("INSERT INTO notify_channels (kind, name, enabled, only_critical, config) VALUES (?,?,?,?,?)",
                                  (kind,) + values).lastrowid
    else:
        conn.execute("UPDATE notify_channels SET name=?, enabled=?, only_critical=?, config=? WHERE id=?", values + (channel_id,))
    if secret:
        conn.execute("UPDATE notify_channels SET secret=? WHERE id=?", (vault.encrypt(secret, _purpose(channel_id)), channel_id))
    return channel_id


def delete_channel(conn, channel_id):
    conn.execute("DELETE FROM notify_channels WHERE id=?", (channel_id,))


def _secret(conn, channel_id):
    row = conn.execute("SELECT secret FROM notify_channels WHERE id=?", (channel_id,)).fetchone()
    return vault.decrypt(row["secret"], _purpose(channel_id)) if row else ""


# --------------------------------------------------------------------------- #
# Senden
# --------------------------------------------------------------------------- #

def send_email(cfg, secret, title, body):
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = title, cfg["sender"], ", ".join(cfg["recipients"])
    message["Date"], message["Message-ID"] = formatdate(localtime=True), make_msgid(domain=cfg["sender"].rsplit("@", 1)[-1])
    message.set_content(body)
    try:
        if cfg.get("security") == "ssl":
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=TIMEOUT, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=TIMEOUT)
        with server:
            if cfg.get("security") == "starttls":
                server.starttls(context=ssl.create_default_context())
            if cfg.get("username"):
                server.login(cfg["username"], secret)
            server.send_message(message)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise NotifyError(str(exc)[:300] or exc.__class__.__name__)


def send_gotify(cfg, secret, title, body, priority):
    data = json.dumps({"title": title, "message": body, "priority": priority}).encode("utf-8")
    request = urllib.request.Request(cfg["url"] + "/message", data=data, method="POST",
                                     headers={"Content-Type": "application/json", "X-Gotify-Key": secret})
    context = None
    if cfg["url"].startswith("https://"):
        context = ssl.create_default_context()
        if not cfg.get("verify", True):          # eigener Dienst mit selbst ausgestelltem Zertifikat
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        try:
            said = json.loads(exc.read().decode("utf-8"))
            text = "{} – {}".format(said.get("error") or "", said.get("errorDescription") or "").strip(" –")
        except (ValueError, AttributeError):
            text = ""
        raise NotifyError("HTTP {}{}".format(exc.code, ": " + text[:250] if text else ""))
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
        raise NotifyError(str(getattr(exc, "reason", exc))[:300])


def send(kind, cfg, secret, title, body, severity="warning", event="open"):
    if kind == "email":
        send_email(cfg, secret, title, body)
    else:        # bei Gotify entscheidet die Dringlichkeit, ob das Telefon klingelt
        send_gotify(cfg, secret, title, body, 2 if event == "close" else 8 if severity == "critical" else 5)


def announce(title, body, failed=False):
    """Eine Meldung, die keine Störung ist – das Ergebnis eines Update-Plans –, sofort an die eingeschalteten Kanäle.
    Ein Kanal «nur Kritisches» bekommt sie nur, wenn etwas gescheitert ist. Sie geht auch in der Ruhezeit hinaus:
    Wer sie am Plan einschaltet, will sie haben. Ein gelungener Lauf kommt mit niedriger Dringlichkeit.
    Gibt (gesendet, [Fehler]) zurück; wiederholt wird nichts."""
    work, errors = [], []
    with db.get() as conn:
        for row in db.all_(conn, "SELECT id, kind, config, only_critical FROM notify_channels WHERE enabled=1 ORDER BY id"):
            if row["only_critical"] and not failed:
                continue
            try:
                work.append((row["kind"], json.loads(row["config"] or "{}"), _secret(conn, row["id"])))
            except vault.VaultError as exc:
                errors.append(str(exc))
    sent = 0
    for kind, cfg, secret in work:                  # gesendet wird ohne offene Verbindung zur Datenbank
        try:
            send(kind, cfg, secret, title, body, "critical" if failed else "warning", "open" if failed else "close")
            sent += 1
        except NotifyError as exc:
            errors.append(str(exc))
    return sent, errors


def _local(value):
    try:
        return datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).astimezone().strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return str(value or "")


def message(incident, event, base_url="", lang=None):
    """Titel und Text einer Meldung, in der Sprache der Installation."""
    lang = lang or config.DEFAULT_LANG
    t = lambda key, **kw: i18n.translate(lang, key, **kw)      # noqa: E731
    rule = t("watch.kind_" + incident["kind"]) + (" " + incident["key"] if incident["key"] else "")
    title = "[{}] {}: {} – {}".format(config.SITE_NAME, t("ntf.event_" + event), incident["system_name"] or "?", rule)
    lines = ["{}: {}".format(t("audit.system"), incident["system_name"] or "?"), "{}: {}".format(t("watch.rule"), rule),
             "{}: {}".format(t("watch.severity"), t("watch.severity_" + incident["severity"]))]
    if incident["detail"]:
        lines.append("{}: {}".format(t("audit.detail"), incident["detail"]))
    lines.append("{}: {}".format(t("watch.since"), _local(incident["opened_at"])))
    if incident["closed_at"]:
        lines.append("{}: {}".format(t("watch.until"), _local(incident["closed_at"])))
    if base_url:
        lines += ["", base_url + "/stoerungen"]
    return title, "\n".join(lines)


# --------------------------------------------------------------------------- #
# Ausgang
# --------------------------------------------------------------------------- #

def queue(conn, incident_id, event):
    """Legt die Meldung für jeden Kanal in den Ausgang, den sie betrifft. Gibt zurück, wie viele es sind."""
    incident = conn.execute("SELECT severity FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not incident or event not in EVENTS:
        return 0
    calm, critical, count = quiet(conn), incident["severity"] == "critical", 0
    for row in conn.execute("SELECT id, only_critical FROM notify_channels WHERE enabled=1").fetchall():
        if not critical and (row["only_critical"] or calm):
            continue
        conn.execute("INSERT INTO notify_outbox (channel_id, incident_id, event) VALUES (?,?,?)", (row["id"], incident_id, event))
        count += 1
    if count:
        conn.execute("UPDATE incidents SET notified_at=datetime('now') WHERE id=?", (incident_id,))
        tasks.nudge("meldungen")
    return count


def repeat_due(conn):
    """Kritische Störungen, die andauern, werden nach der eingestellten Zeit noch einmal gemeldet."""
    hours = int(settings(conn)["repeat_hours"] or 0)
    if not hours:
        return 0
    rows = conn.execute(
        "SELECT i.id FROM incidents i LEFT JOIN systems s ON s.id=i.system_id WHERE i.closed_at IS NULL AND i.silent=0 "
        "AND i.severity='critical' AND i.notified_at IS NOT NULL AND i.notified_at <= datetime('now', ?) "
        "AND (s.maintenance_until IS NULL OR s.maintenance_until <= datetime('now'))", ("-{} hours".format(hours),)).fetchall()
    return sum(1 for row in rows if queue(conn, row["id"], "repeat"))


_flushing = threading.Lock()


def flush():
    """Sendet, was im Ausgang wartet. Gibt (gesendet, gescheitert) zurück. Läuft nie zweimal zugleich, damit keine
    Meldung doppelt hinausgeht."""
    if not _flushing.acquire(blocking=False):
        return 0, 0
    try:
        return _flush()
    finally:
        _flushing.release()


def _flush():
    with db.get() as conn:
        base = settings(conn)["base_url"]
        rows = db.all_(conn, "SELECT o.id, o.event, o.tries, o.channel_id, o.incident_id, c.kind, c.config FROM notify_outbox o "
                             "JOIN notify_channels c ON c.id=o.channel_id WHERE o.sent_at IS NULL AND o.tries < ? "
                             "AND o.next_try <= datetime('now') ORDER BY o.id LIMIT 50", (MAX_TRIES,))
        work = []
        for row in rows:
            incident = db.one(conn, "SELECT * FROM incidents WHERE id=?", (row["incident_id"],))
            try:
                secret = _secret(conn, row["channel_id"])
            except vault.VaultError as exc:
                secret, incident = None, None
                conn.execute("UPDATE notify_outbox SET tries=?, error=? WHERE id=?", (MAX_TRIES, str(exc), row["id"]))
            if incident:
                work.append((row, json.loads(row["config"] or "{}"), secret, incident, message(incident, row["event"], base)))
    sent = failed = 0
    for row, cfg, secret, incident, (title, body) in work:        # gesendet wird ohne offene Verbindung zur Datenbank
        try:
            send(row["kind"], cfg, secret, title, body, incident["severity"], row["event"])
            error = ""
        except NotifyError as exc:
            error = str(exc)
        with db.get() as conn:
            if error:
                failed += 1
                wait = BACKOFF[min(row["tries"], len(BACKOFF) - 1)]
                conn.execute("UPDATE notify_outbox SET tries=tries+1, error=?, next_try=datetime('now', ?) WHERE id=?",
                             (error[:500], "+{} seconds".format(wait), row["id"]))
                conn.execute("UPDATE notify_channels SET last_error=? WHERE id=?", (error[:500], row["channel_id"]))
            else:
                sent += 1
                conn.execute("UPDATE notify_outbox SET sent_at=datetime('now'), error='' WHERE id=?", (row["id"],))
                conn.execute("UPDATE notify_channels SET last_ok=datetime('now'), last_error='' WHERE id=?", (row["channel_id"],))
    return sent, failed


def test(channel_id, lang=None):
    """Sendet sofort eine Probe-Meldung über den Kanal. Gibt '' zurück oder den Grund, warum es nicht ging."""
    with db.get() as conn:
        row = channel(conn, channel_id)
        if not row:
            return "?"
        secret = _secret(conn, channel_id)
    t = lambda key, **kw: i18n.translate(lang or config.DEFAULT_LANG, key, **kw)      # noqa: E731
    try:
        send(row["kind"], row["config"], secret, "[{}] {}".format(config.SITE_NAME, t("ntf.test_title")), t("ntf.test_body"), "warning", "open")
        error = ""
    except NotifyError as exc:
        error = str(exc)
    with db.get() as conn:
        if error:
            conn.execute("UPDATE notify_channels SET last_error=? WHERE id=?", (error[:500], channel_id))
        else:
            conn.execute("UPDATE notify_channels SET last_ok=datetime('now'), last_error='' WHERE id=?", (channel_id,))
    return error


def waiting(conn):
    """Meldungen, die noch hinaus sollen oder aufgegeben wurden – für die Seite."""
    return db.all_(conn, "SELECT o.*, c.name AS channel_name, i.system_name, i.kind FROM notify_outbox o JOIN notify_channels c "
                         "ON c.id=o.channel_id LEFT JOIN incidents i ON i.id=o.incident_id WHERE o.sent_at IS NULL ORDER BY o.id DESC LIMIT 30")


@tasks.every(30, "meldungen")
def tick():
    with db.get() as conn:
        repeat_due(conn)
        conn.execute("DELETE FROM notify_outbox WHERE created_at < datetime('now', '-30 days')")
    tasks.spawn(flush)          # neben dem Zeitgeber: Ein Mailserver, der nicht antwortet, hält sonst alles auf
