"""Vorlagen für Anwendungen: einmal beschreiben, auf vielen Systemen anlegen.

Eine Vorlage hält fest, woraus eine Anwendung besteht – ihren Dienst bei systemd, die Adresse, die antworten soll, den
erwarteten Text, ihre Konfigurationsdateien und die Namen ihrer Aktionen. Wo sich das von System zu System unterscheidet, steht ein **Platzhalter** in geschweiften Klammern:

- ``{adresse}`` und ``{system}`` füllt Maschinist selbst – mit der Adresse und dem Namen des gewählten Systems;
- alle anderen beschreibt die Vorlage als **Parameter** (Bezeichnung, Vorgabe, Hinweis); sie erscheinen beim Anwenden
  als Formular.

Eine Vorlage enthält keine Befehle: Was Maschinist auf einem Server auslösen darf, bestimmt der Server (Entscheid 19).
Sie lässt sich aus einer eingerichteten Anwendung speichern und als Datei (JSON) aus- und einlesen. Einige allgemeine
liegen bei, im Ordner ``vorlagen`` – unveränderlich, aber als Kopie anpassbar.
"""
import json
import re
from pathlib import Path

from . import apps, db, i18n, ssh, systems

MARK, FORMAT = "maschinist_vorlage", 2      # Fassung 2 kennt Dateien und Aktionen; ohne sie schreibt Maschinist weiter Fassung 1
BUILTIN = ("adresse", "system")             # füllt Maschinist aus dem gewählten System
KEY = re.compile(r"[a-z][a-z0-9_]{0,23}")
HOLE = re.compile(r"\{([^{}]*)\}")
PARAMS_MAX = 12
FILE_MAX = 65536                            # grösser ist keine Vorlage
SHIPPED_DIR = Path(__file__).parent / "vorlagen"
SHIPPED = "m-"                              # so beginnt der Verweis auf eine mitgelieferte Vorlage
TEXTS = {"name": 60, "description": 300, "app_name": 60, "unit": 200, "url": 500, "expect_text": apps.TEXT_MAX, "note": 2000}
Invalid = apps.Invalid
LANG = i18n.LANGS[0]                       # in dieser Sprache stehen eigene Vorlagen ohnehin; mitgelieferte fallen auf sie zurück


def _local(value, lang):
    """Mitgelieferte Vorlagen nennen Texte je Sprache: {"de": …, "en": …}. Alles andere ist schon Text."""
    if isinstance(value, dict):
        value = value.get(lang) or value.get(LANG) or next(iter(value.values()), "")
    return value if isinstance(value, str) else ""


def holes(pattern):
    return HOLE.findall(pattern or "")


def fill(pattern, values):
    """Setzt die Platzhalter ein. Wirft ``Invalid``, wenn einer keinen Wert hat."""
    def one(match):
        if match.group(1) not in values:
            raise Invalid("tpl.err_hole", name=match.group(1))
        return values[match.group(1)]
    return HOLE.sub(one, pattern or "")


def clean(data, lang=LANG):
    """Prüft die Angaben einer Vorlage – aus dem Formular, einer Datei oder dem mitgelieferten Ordner – und gibt sie
    in fester Form zurück. Wirft ``Invalid``."""
    if not isinstance(data, dict):
        raise Invalid("tpl.err_file")
    found = {}
    for field, limit in TEXTS.items():
        text = _local(data.get(field), lang)
        text = " ".join(text.split()) if field in ("name", "app_name") else text.strip()
        if len(text) > limit or (field in ("unit", "url") and re.search(r"\s", text)):
            raise Invalid("tpl.err_field", field=field, n=limit)
        found[field] = text
    if not found["name"]:
        raise Invalid("tpl.err_name")
    found["app_name"] = found["app_name"] or found["name"]
    found["verify"] = data.get("verify") in (True, 1, "1", "on")
    params, seen = [], set()
    raw = data.get("params") or []
    if not isinstance(raw, list) or len(raw) > PARAMS_MAX:
        raise Invalid("tpl.err_params", n=PARAMS_MAX)
    for item in raw:
        if not isinstance(item, dict):
            raise Invalid("tpl.err_file")
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        if not KEY.fullmatch(key) or key in BUILTIN or key in seen:
            raise Invalid("tpl.err_key", param=key)
        seen.add(key)
        params.append({"key": key, "label": _local(item.get("label"), lang).strip()[:60] or key,
                       "default": _local(item.get("default"), lang).strip()[:200], "hint": _local(item.get("hint"), lang).strip()[:200]})
    found["params"] = params
    known = set(BUILTIN) | seen
    # Dateien: Pfade, auch mit Platzhaltern. Aktionen: Name und Bezeichnung – den Befehl dazu kennt nur der Server.
    files = data.get("files") or []
    files = files.splitlines() if isinstance(files, str) else files
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        raise Invalid("tpl.err_file")
    found["files"] = list(dict.fromkeys(f.strip() for f in files if f.strip()))
    actions = data.get("actions") or []
    if isinstance(actions, list):
        if not all(isinstance(a, dict) for a in actions):
            raise Invalid("tpl.err_file")
        actions = "\n".join("{} | {}".format(str(a.get("name") or ""), _local(a.get("label"), lang)) for a in actions)
    found["actions"] = [{"name": name, "label": label} for name, label in apps.parse_actions(actions if isinstance(actions, str) else "")]
    if len(found["files"]) > apps.EXTRAS_MAX:
        raise Invalid("app.err_many", n=apps.EXTRAS_MAX)
    for field in ("app_name", "unit", "url"):
        for name in holes(found[field]):
            if name not in known:
                raise Invalid("tpl.err_hole", name=name)
    for path in found["files"]:
        for name in holes(path):
            if name not in known:
                raise Invalid("tpl.err_hole", name=name)
        if not ssh.FILE.fullmatch(fill(path, dict.fromkeys(known, "x"))) or len(path) > apps.PATH_MAX:
            raise Invalid("app.err_file", path=path[:80])
    if not found["unit"] and not found["url"]:
        raise Invalid("app.err_nothing")
    # Mit einem Probewert in jedem Platzhalter muss etwas Gültiges herauskommen – sonst scheitert die Vorlage erst beim Anwenden.
    probe = fill(found["unit"], dict.fromkeys(known, "x"))
    if probe and not ssh.UNIT.fullmatch(probe if "." in probe else probe + ".service"):
        raise Invalid("app.err_unit")
    probe = fill(found["url"], dict.fromkeys(known, "x"))
    if probe and not found["url"].startswith("{") and not apps.URL.fullmatch(probe):
        raise Invalid("app.err_url")
    return found


# --------------------------------------------------------------------------- #
# Mitgelieferte Vorlagen
# --------------------------------------------------------------------------- #

def shipped(lang=LANG):
    """Die Vorlagen aus dem Ordner ``vorlagen``, in der gewünschten Sprache, nach Name sortiert."""
    found = []
    for path in sorted(SHIPPED_DIR.glob("*.json")):
        entry = clean(json.loads(path.read_text(encoding="utf-8")), lang)
        entry.update(ref=SHIPPED + path.stem, id=None, shipped=True)
        found.append(entry)
    return sorted(found, key=lambda e: e["name"].casefold())


# --------------------------------------------------------------------------- #
# Eigene Vorlagen
# --------------------------------------------------------------------------- #

def _shape(row):
    row["params"] = json.loads(row.pop("params") or "[]")
    row["files"], row["actions"] = json.loads(row.get("files") or "[]"), json.loads(row.get("actions") or "[]")
    row["verify"] = bool(row["verify"])
    row.update(ref=str(row["id"]), shipped=False)
    return row


def own(conn):
    return [_shape(r) for r in db.all_(conn, "SELECT * FROM app_templates ORDER BY name COLLATE NOCASE")]


def get(conn, ref, lang=LANG):
    """Eine Vorlage über ihren Verweis: die Nummer einer eigenen oder ``m-<Datei>`` einer mitgelieferten."""
    ref = str(ref or "")
    if ref.startswith(SHIPPED):
        return next((e for e in shipped(lang) if e["ref"] == ref), None)
    if not ref.isdigit():
        return None
    row = db.one(conn, "SELECT * FROM app_templates WHERE id=?", (int(ref),))
    return _shape(row) if row else None


def save(conn, template_id, data, lang=LANG):
    """Legt eine eigene Vorlage an (``template_id`` None) oder ändert sie; gibt ihre Nummer zurück."""
    found = clean(data, lang)
    if conn.execute("SELECT 1 FROM app_templates WHERE name=? AND id IS NOT ?", (found["name"], template_id)).fetchone():
        raise Invalid("tpl.err_exists", name=found["name"])
    values = (found["name"], found["description"], found["app_name"], found["unit"], found["url"], found["expect_text"],
              1 if found["verify"] else 0, found["note"], json.dumps(found["params"], ensure_ascii=False),
              json.dumps(found["files"]), json.dumps(found["actions"], ensure_ascii=False))
    if template_id is None:
        return conn.execute("INSERT INTO app_templates (name, description, app_name, unit, url, expect_text, verify, note, params, files, actions) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?)", values).lastrowid
    conn.execute("UPDATE app_templates SET name=?, description=?, app_name=?, unit=?, url=?, expect_text=?, verify=?, note=?, params=?, "
                 "files=?, actions=?, changed_at=datetime('now') WHERE id=?", values + (template_id,))
    return template_id


def delete(conn, template_id):
    conn.execute("DELETE FROM app_templates WHERE id=?", (template_id,))


def free_name(conn, name):
    """Der Name, unter dem eine eingelesene oder kopierte Vorlage Platz findet: «Name», sonst «Name (2)», «Name (3)» …"""
    taken = {r[0].casefold() for r in conn.execute("SELECT name FROM app_templates")}
    if name.casefold() not in taken:
        return name
    for n in range(2, 1000):
        tail = " ({})".format(n)
        candidate = name[:TEXTS["name"] - len(tail)] + tail
        if candidate.casefold() not in taken:
            return candidate
    raise Invalid("tpl.err_exists", name=name)


# --------------------------------------------------------------------------- #
# Als Datei
# --------------------------------------------------------------------------- #

def dump(template):
    """Die Vorlage als Text einer Datei."""
    extras = bool(template.get("files") or template.get("actions"))
    body = {MARK: FORMAT if extras else 1}      # ohne Dateien und Aktionen liest sie auch ein Maschinist vor 0.19
    body.update({field: template[field] for field in TEXTS})
    body["verify"] = bool(template["verify"])
    body["params"] = [{k: p[k] for k in ("key", "label", "default", "hint")} for p in template["params"]]
    if extras:
        body["files"] = list(template.get("files") or [])
        body["actions"] = [{"name": a["name"], "label": a["label"]} for a in template.get("actions") or []]
    return json.dumps(body, ensure_ascii=False, indent=2) + "\n"


def load(raw, lang=LANG):
    """Liest eine Datei: gibt die geprüften Angaben zurück. Wirft ``Invalid``."""
    if len(raw) > FILE_MAX:
        raise Invalid("tpl.err_size")
    try:
        data = json.loads(raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw)
    except (UnicodeDecodeError, ValueError):
        raise Invalid("tpl.err_file")
    if not isinstance(data, dict) or MARK not in data:
        raise Invalid("tpl.err_file")
    if not isinstance(data[MARK], int) or isinstance(data[MARK], bool) or data[MARK] < 1:
        raise Invalid("tpl.err_file")
    if data[MARK] > FORMAT:             # von einem neueren Maschinist: Sie könnte etwas verlangen, das diese Fassung nicht kennt
        raise Invalid("tpl.err_newer")
    return clean(data, lang)


def file_name(template):
    slug = re.sub(r"[^a-z0-9]+", "-", template["name"].lower().replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")).strip("-")
    return "vorlage-{}.json".format(slug or "anwendung")


# --------------------------------------------------------------------------- #
# Aus einer Anwendung, auf ein System
# --------------------------------------------------------------------------- #

def address_of(conn, system):
    """Die Adresse, unter der Maschinist das System erreicht: die des Zugangs über SSH, sonst die des Systems."""
    access = systems.accesses(conn, system["id"]).get("ssh") or {}
    return (access.get("address") or system["address"] or "").strip()


def from_app(conn, entry):
    """Der Entwurf einer Vorlage aus einer eingerichteten Anwendung. Steht in ihrer Adresse die Adresse des Systems,
    wird daraus der Platzhalter – damit die Vorlage auf ein anderes System passt."""
    system = systems.system(conn, entry["system_id"])
    address = address_of(conn, system) if system else ""
    url = entry["url"]
    match = re.fullmatch(r"(https?://)([^/:\s]+)(.*)", url)
    if match and address and match.group(2).casefold() == address.casefold():
        url = match.group(1) + "{adresse}" + match.group(3)
    return {"name": entry["name"], "description": "", "app_name": "{} ({{system}})".format(entry["name"])[:TEXTS["app_name"]],
            "unit": entry["unit"], "url": url, "expect_text": entry["expect_text"], "verify": bool(entry["verify"]),
            "note": entry["note"], "params": [], "files": [f["path"] for f in apps.files(conn, entry["id"])],
            "actions": [{"name": a["name"], "label": a["label"]} for a in apps.actions(conn, entry["id"])]}


def apply(conn, template, form):
    """Legt aus der Vorlage eine Anwendung an: ``form`` nennt das System (``system_id``), auf Wunsch den Namen
    (``name``) und die Werte der Parameter (``p_<Schlüssel>``). Gibt die Nummer der Anwendung zurück. Wirft ``Invalid``."""
    system_id = systems._int(form.get("system_id"))
    system = systems.system(conn, system_id) if system_id else None
    if not system:
        raise Invalid("app.err_system")
    values = {"system": system["name"], "adresse": address_of(conn, system)}
    files, actions = template.get("files") or [], template.get("actions") or []
    used = set(holes(template["unit"]) + holes(template["url"]) + holes(template["app_name"]) + [name for path in files for name in holes(path)])
    if "adresse" in used and not values["adresse"]:
        raise Invalid("tpl.err_address", name=system["name"])
    for param in template["params"]:
        value = str(form.get("p_" + param["key"]) or "").strip()
        if not value or len(value) > 200:
            raise Invalid("tpl.err_param", label=param["label"])
        values[param["key"]] = value
    name = " ".join(str(form.get("name") or "").split()) or fill(template["app_name"], values)
    return apps.save(conn, None, {"name": name[:apps.NAME_MAX], "system_id": system_id, "unit": fill(template["unit"], values),
                                  "url": fill(template["url"], values), "expect_text": template["expect_text"],
                                  "verify": "1" if template["verify"] else "", "note": template["note"],
                                  "files": "\n".join(fill(path, values) for path in files),
                                  "actions": "\n".join("{} | {}".format(a["name"], a["label"]) for a in actions)})
