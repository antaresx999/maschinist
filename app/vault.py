"""Tresor: verschlüsselt Zugangsdaten, bevor sie in die Datenbank gehen.

AES-256-GCM mit einem Schlüssel aus einer eigenen Datei (``config.VAULT_KEY``), die nur der Dienst lesen kann.
Das schützt eine kopierte Datenbank und eine Sicherung ohne den Schlüssel – nicht vor jemandem, der auf diesem
Rechner Root ist. Jeder Wert ist an seinen Zweck gebunden: Ein Passwort lässt sich nicht an eine andere Stelle
der Datenbank verschieben und dort entschlüsseln.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

PREFIX = "v1:"
_cache = {}


class VaultError(RuntimeError):
    """Der Wert lässt sich nicht entschlüsseln: falscher Schlüssel, falscher Zweck oder beschädigt."""


def _key():
    if "key" not in _cache:
        path = config.VAULT_KEY
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(base64.b64encode(AESGCM.generate_key(256)).decode() + "\n")
        except FileExistsError:
            pass
        try:
            key = base64.b64decode(path.read_text().strip(), validate=True)
        except (OSError, ValueError) as exc:
            raise VaultError("Der Schlüssel des Tresors ist nicht lesbar: {}".format(exc))
        if len(key) != 32:
            raise VaultError("Der Schlüssel des Tresors hat die falsche Länge.")
        _cache["key"] = key
    return _cache["key"]


def reload():
    """Liest den Schlüssel beim nächsten Gebrauch neu (nach einer Wiederherstellung)."""
    _cache.clear()


def encrypt(text, purpose):
    """Verschlüsselt einen Text. Ein leerer Text bleibt leer: Es gibt nichts zu schützen."""
    if not text:
        return ""
    nonce = os.urandom(12)
    sealed = AESGCM(_key()).encrypt(nonce, text.encode("utf-8"), purpose.encode("utf-8"))
    return PREFIX + base64.b64encode(nonce + sealed).decode()


def decrypt(token, purpose):
    if not token:
        return ""
    if not token.startswith(PREFIX):
        raise VaultError("Unbekannte Fassung des Tresors.")
    try:
        raw = base64.b64decode(token[len(PREFIX):], validate=True)
        return AESGCM(_key()).decrypt(raw[:12], raw[12:], purpose.encode("utf-8")).decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise VaultError("Der Wert lässt sich mit diesem Schlüssel nicht lesen.") from exc
