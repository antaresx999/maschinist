"""Die Module des Programms und die Rechte der Benutzer daran.

Namen und Beschreibungen stehen in den Sprachdateien unter ``mod.<key>.…``.
"""

NONE, READ, WRITE = 0, 1, 2

# icon: Pfad für ein 24×24-Sinnbild (Strichzeichnung); stage: Etappe aus docs/konzept.md;
# built: Das Modul hat eigene Seiten (sonst zeigt seine Adresse, was geplant ist)
MODULES = [
    {"key": "ipmi", "path": "/ipmi", "stage": "E2", "built": False,
     "icon": "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01M12 7h4M12 17h4"},
    {"key": "systeme", "path": "/systeme", "stage": "E7", "built": False,
     "icon": "M3 5h18v12H3zM8 21h8M12 17v4M7 9l3 2-3 2M12 13h4"},
    {"key": "anwendungen", "path": "/anwendungen", "stage": "E11", "built": False,
     "icon": "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"},
]
BY_KEY = {m["key"]: m for m in MODULES}
KEYS = [m["key"] for m in MODULES]


def rights_of(conn, user):
    """Recht je Modul als {key: 0|1|2}. Administratoren dürfen überall schreiben."""
    if user["role"] == "admin":
        return {k: WRITE for k in KEYS}
    rights = {k: NONE for k in KEYS}
    for row in conn.execute("SELECT module, level FROM user_rights WHERE user_id=?", (user["id"],)):
        if row["module"] in rights:
            rights[row["module"]] = row["level"]
    return rights


def set_rights(conn, user_id, rights):
    conn.execute("DELETE FROM user_rights WHERE user_id=?", (user_id,))
    for key, level in rights.items():
        if key in BY_KEY and level in (READ, WRITE):
            conn.execute("INSERT INTO user_rights (user_id, module, level) VALUES (?,?,?)", (user_id, key, level))


def visible(rights):
    return [m for m in MODULES if rights.get(m["key"], NONE) >= READ]


# Kennzahlen fürs Dashboard: Ein gebautes Modul trägt hier eine Funktion (conn, user, t) -> [(Bezeichnung, Wert)] ein.
SUMMARIES = {}


def summary(conn, user, key, t):
    return SUMMARIES[key](conn, user, t) if key in SUMMARIES else []
