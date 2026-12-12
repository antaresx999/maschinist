"""Notfall-Befehle auf dem Server – für den Fall, dass sich niemand mehr als Administrator anmelden kann.

    python -m app.rescue totp-off <benutzer>    schaltet den zweiten Faktor eines Kontos aus
    python -m app.rescue password <benutzer>    setzt ein neues, zufälliges Passwort und zeigt es an

Aufruf als Benutzer des Dienstes, mit dessen Einstellungen (siehe README, «Wenn sich niemand mehr anmelden kann»).
"""
import secrets
import sys

from . import config, db, totp
from .security import hash_password


def main(argv):
    if len(argv) != 2 or argv[0] not in ("totp-off", "password"):
        print(__doc__)
        return 2
    config.ensure_dirs()
    db.init()
    with db.get() as conn:
        user = db.one(conn, "SELECT id, username, session_epoch FROM users WHERE username=?", (argv[1],))
        if not user:
            print("Den Benutzer «{}» gibt es nicht.".format(argv[1]))
            return 1
        if argv[0] == "totp-off":
            totp.switch_off(conn, user["id"])
            print("Der zweite Faktor von «{}» ist ausgeschaltet.".format(user["username"]))
        else:
            password = secrets.token_urlsafe(12)
            conn.execute("UPDATE users SET password_hash=?, session_epoch=?, active=1 WHERE id=?",
                         (hash_password(password), user["session_epoch"] + 1, user["id"]))
            print("Neues Passwort für «{}»: {}".format(user["username"], password))
            print("Bitte nach der Anmeldung gleich ändern.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
