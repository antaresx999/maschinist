"""Zweiter Faktor bei der Anmeldung: Einmalcodes nach RFC 6238 (TOTP), wie sie Authenticator-Apps erzeugen.

Sechs Ziffern, 30 Sekunden, SHA-1 – das, was jede App versteht. Dazu Wiederherstellungscodes für den Fall,
dass das Gerät fehlt: Sie gelten je einmal und liegen nur als Prüfsumme in der Datenbank.

Das Geheimnis selbst steht lesbar in der Datenbank (sonst könnte Maschinist keinen Code prüfen). Wer die
Datenbank lesen kann, kann darum Codes erzeugen – der zweite Faktor schützt vor einem erratenen oder
abgegriffenen Passwort, nicht vor jemandem mit Zugriff auf den Server.
"""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
import urllib.parse

PERIOD, DIGITS = 30, 6
RECOVERY_CODES = 10


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret, step):
    """Der Code des Zeitschritts (Zeit in Sekunden ÷ 30)."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def verify(secret, code, last_step=0, now=None, window=1):
    """Prüft einen Code. Gibt den Zeitschritt zurück, zu dem er passt, sonst None.

    Die Uhr des Geräts darf um einen Schritt vor- oder nachgehen. Ein Schritt, der schon einmal gegolten hat
    (``last_step``), gilt nicht noch einmal – ein mitgelesener Code lässt sich so nicht wiederverwenden.
    """
    code = re.sub(r"\s", "", str(code or ""))
    if not secret or not re.fullmatch(r"\d{%d}" % DIGITS, code):
        return None
    current = int((time.time() if now is None else now) // PERIOD)
    found = None
    for step in range(max(current - window, 0), current + window + 1):       # alle Schritte prüfen: gleich viel Zeit
        if hmac.compare_digest(code_at(secret, step), code) and step > last_step:
            found = step
    return found


def uri(secret, username, issuer):
    """Adresse für den QR-Code, wie ihn Authenticator-Apps lesen."""
    label = "{}:{}".format(urllib.parse.quote(issuer), urllib.parse.quote(username))
    return "otpauth://totp/{}?{}".format(label, urllib.parse.urlencode(
        {"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": PERIOD}))


def qr_data_uri(text):
    """QR-Code als Bild in der Seite (SVG), ohne Datei und ohne fremden Dienst."""
    import segno
    return segno.make(text, error="m").svg_data_uri(scale=5, border=2, dark="#000", light="#fff")


def grouped(secret):
    """Das Geheimnis in Vierergruppen, zum Abtippen."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def new_recovery_codes():
    """Zehn Codes der Form «abcde-fghij» (je 50 Bit Zufall)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"       # ohne 0/o, 1/l/i
    return ["{}-{}".format("".join(secrets.choice(alphabet) for _ in range(5)),
                           "".join(secrets.choice(alphabet) for _ in range(5))) for _ in range(RECOVERY_CODES)]


def recovery_hash(code):
    """Prüfsumme eines Wiederherstellungscodes; Gross- und Kleinschreibung, Striche und Leerzeichen zählen nicht."""
    return hashlib.sha256(re.sub(r"[\s\-]", "", str(code or "")).lower().encode()).hexdigest()


def store_recovery_codes(conn, user_id):
    """Ersetzt die Wiederherstellungscodes des Benutzers und gibt die neuen zurück – nur dieses eine Mal lesbar."""
    codes = new_recovery_codes()
    conn.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
    conn.executemany("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?,?)", [(user_id, recovery_hash(c)) for c in codes])
    return codes


def use_recovery_code(conn, user_id, code):
    """Löst einen Wiederherstellungscode ein. Gibt zurück, wie viele noch übrig sind, oder None, wenn er nicht gilt."""
    done = conn.execute("UPDATE recovery_codes SET used_at=datetime('now') WHERE user_id=? AND code_hash=? AND used_at IS NULL",
                        (user_id, recovery_hash(code))).rowcount
    if not done:
        return None
    return conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (user_id,)).fetchone()[0]


def check(conn, user, code):
    """Prüft bei der Anmeldung einen Code der App oder einen Wiederherstellungscode.

    Gibt ('app', None), ('recovery', Zahl der übrigen Codes) oder None zurück. ``user`` braucht id, totp_secret, totp_step.
    """
    step = verify(user["totp_secret"], code, user["totp_step"])
    if step:
        conn.execute("UPDATE users SET totp_step=? WHERE id=?", (step, user["id"]))
        return "app", None
    left = use_recovery_code(conn, user["id"], code)
    return ("recovery", left) if left is not None else None


def switch_off(conn, user_id):
    conn.execute("UPDATE users SET totp_on=0, totp_secret='', totp_step=0 WHERE id=?", (user_id,))
    conn.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
