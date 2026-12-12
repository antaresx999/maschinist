"""Sprachen: Texte aus app/locale/<sprache>.json, Wahl der Sprache je Besucher."""
import json
from pathlib import Path

LANGS = ["de", "it", "fr", "en"]
LANG_NAMES = {"de": "Deutsch", "it": "Italiano", "fr": "Français", "en": "English"}
FALLBACK = "de"

_DIR = Path(__file__).parent / "locale"
TEXTS = {lang: json.loads((_DIR / (lang + ".json")).read_text(encoding="utf-8")) for lang in LANGS}


def translate(lang, key, **kw):
    """Text in der Sprache; fehlt er, der deutsche; fehlt auch der, der Schlüssel selbst."""
    text = TEXTS.get(lang, {}).get(key)
    if text is None:
        text = TEXTS[FALLBACK].get(key, key)
    if kw and isinstance(text, str):
        try:
            return text.format(**kw)
        except (KeyError, IndexError):
            return text
    return text


def known(key):
    return key in TEXTS[FALLBACK]


def from_header(header):
    """Erste passende Sprache aus dem Kopf «Accept-Language» des Browsers, sonst None."""
    wanted = []
    for part in (header or "").split(","):
        tag, _, q = part.strip().partition(";q=")
        try:
            weight = float(q) if q else 1.0
        except ValueError:
            weight = 0.0
        if tag:
            wanted.append((weight, tag.split("-")[0].lower()))
    for _, code in sorted(wanted, key=lambda w: -w[0]):
        if code in LANGS:
            return code
    return None
