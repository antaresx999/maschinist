"""Etappe E1: der Tresor für Zugangsdaten."""
import base64
import stat

import pytest

from app import config, vault


def test_verschluesseln_und_lesen():
    sealed = vault.encrypt("geheim-äöü 123", "access:1:bmc")
    assert sealed.startswith("v1:") and "geheim" not in sealed
    assert vault.decrypt(sealed, "access:1:bmc") == "geheim-äöü 123"
    assert vault.encrypt("geheim-äöü 123", "access:1:bmc") != sealed          # jedes Mal ein anderer Zufallswert
    assert vault.encrypt("", "x") == "" and vault.decrypt("", "x") == ""       # nichts zu schützen
    assert stat.S_IMODE(config.VAULT_KEY.stat().st_mode) == 0o600
    assert len(base64.b64decode(config.VAULT_KEY.read_text().strip())) == 32


def test_falscher_zweck_und_verfaelschtes():
    sealed = vault.encrypt("passwort", "access:1:bmc")
    with pytest.raises(vault.VaultError):
        vault.decrypt(sealed, "access:2:bmc")                                   # an ein anderes System verschoben
    raw = bytearray(base64.b64decode(sealed[3:]))
    raw[-1] ^= 1
    with pytest.raises(vault.VaultError):
        vault.decrypt("v1:" + base64.b64encode(bytes(raw)).decode(), "access:1:bmc")
    for broken in ("v2:abc", "ohne-vorspann", "v1:kein base64 !"):
        with pytest.raises(vault.VaultError):
            vault.decrypt(broken, "access:1:bmc")


def test_anderer_schluessel_liest_nichts(tmp_path, monkeypatch):
    sealed = vault.encrypt("passwort", "zweck")
    monkeypatch.setattr(config, "VAULT_KEY", tmp_path / "anderer.key")
    vault.reload()
    try:
        with pytest.raises(vault.VaultError):
            vault.decrypt(sealed, "zweck")
        (tmp_path / "kurz.key").write_text(base64.b64encode(b"zu kurz").decode())
        monkeypatch.setattr(config, "VAULT_KEY", tmp_path / "kurz.key")
        vault.reload()
        with pytest.raises(vault.VaultError):
            vault.encrypt("x", "zweck")
    finally:
        monkeypatch.undo()
        vault.reload()
    assert vault.decrypt(sealed, "zweck") == "passwort"
