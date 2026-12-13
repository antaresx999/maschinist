"""Etappe E6: grafische Konsole – gegen einen nachgestellten BMC (tests/fake_redfish.py), nie gegen ein echtes Gerät."""
import re

from app import bmc, db, redfish, systems

from .test_schalten import device      # noqa: F401 (Fixture)
from .test_systeme import add_bmc, add_system


def open_console(client, sid, **more):
    return client.post("/ipmi/{}/bild".format(sid), data=dict({"csrf": client.csrf}, **more))


def last_audit():
    with db.get() as conn:
        row = db.all_(conn, "SELECT action, ok, detail FROM audit ORDER BY id DESC LIMIT 1")[0]
    return row["action"], row["ok"], row["detail"]


def target(html):
    found = re.search(r'<meta http-equiv="refresh" content="0; url=([^"]+)">', html)
    return found.group(1) if found else None


def test_grafische_konsole_oeffnen(admin, clean, device, make_user):      # noqa: F811
    sid = add_system(admin, "Server Bild")
    add_bmc(admin, sid, address="127.0.0.1", port=str(device.port), protocol="redfish")
    assert bmc.poll(sid) is True
    html = admin.get("/ipmi/{}".format(sid)).text
    assert 'action="/ipmi/{}/bild" target="_blank"'.format(sid) in html and "Grafische Konsole" in html

    r = open_console(admin, sid)
    assert r.status_code == 200 and "Die grafische Konsole des BMC öffnet sich" in r.text
    url = target(r.text)
    # der Browser geht zum BMC selbst – an die Stelle mit dem Schlüssel für diese eine Sitzung
    assert url == "https://127.0.0.1:{}/redfish/Muster0001Schluessel.IKVM".format(device.port)
    assert 'href="{}"'.format(url) in r.text and "no-store" in r.headers["cache-control"]
    assert last_audit() == ("kvm_open", 1, "")              # im Protokoll steht, wer sie geöffnet hat – nie der Schlüssel
    assert target(open_console(admin, sid).text).endswith("/redfish/Muster0002Schluessel.IKVM")      # jedes Mal ein neuer

    # ein blosser Aufruf der Adresse löst nichts aus: Er zeigt die Rückfrage mit dem Knopf
    r = admin.get("/ipmi/{}/bild".format(sid))
    assert r.status_code == 200 and "Die grafische Konsole von «Server Bild» öffnen?" in r.text and target(r.text) is None
    assert device.ikvm_count == 2 and last_audit() == ("kvm_open", 1, "")
    # nur mit Schreibrecht, nur mit Formular-Token
    reader = make_user("betrachterin", {"ipmi": 1})
    assert open_console(reader, sid).status_code == 403 and "/bild" not in reader.get("/ipmi/{}".format(sid)).text
    assert reader.get("/ipmi/{}/bild".format(sid)).status_code == 403
    assert open_console(admin, sid, csrf="falsch").status_code == 400
    assert open_console(admin, 9999).status_code == 404
    assert device.ikvm_count == 2


def test_bmc_ohne_grafische_konsole_und_fremde_adresse(admin, clean, device):      # noqa: F811
    sid = add_system(admin, "Server Ohne")
    add_bmc(admin, sid, address="127.0.0.1", port=str(device.port), protocol="redfish")
    device.ikvm = False
    r = open_console(admin, sid)
    assert r.status_code == 502 and target(r.text) is None
    assert "Die grafische Konsole liess sich nicht öffnen. Dieser BMC gibt über Redfish keine Adresse" in r.text
    assert 'href="https://127.0.0.1:{}/"'.format(device.port) in r.text        # der Absprung zur Weboberfläche bleibt
    assert last_audit()[:2] == ("kvm_open", 0)
    # Maschinist schickt den Browser nur an eine Stelle auf dem BMC selbst
    device.ikvm = True
    for bad in (17, "https://anderswo.beispiel.ch/x.IKVM", "//anderswo.beispiel.ch/x.IKVM", "/redfish/x.IKVM?weiter=1", "/redfish/x.html",
                "/redfish/a b.IKVM", "javascript:alert(1)//.IKVM"):
        device.ikvm_uri = bad
        r = open_console(admin, sid)
        assert r.status_code == 502 and target(r.text) is None and "anderswo" not in r.text, bad
    assert "nicht wie erwartet geantwortet" in r.text
    # falsches Passwort: die Ursache in Worten
    device.ikvm_uri = ""
    device.users["maschinist"] = "ein anderes"
    r = open_console(admin, sid)
    assert r.status_code == 502 and "Der BMC lehnt das Passwort ab" in r.text and "HTTP 401" in r.text


def test_zugang_ueber_ipmi_fragt_ueber_redfish(admin, clean, device, monkeypatch):      # noqa: F811
    """Ist beim Zugang IPMI gewählt, fragt Maschinist mit demselben Benutzer über HTTPS – und merkt sich das Zertifikat."""
    sid = add_system(admin, "Server Gemischt")
    add_bmc(admin, sid, address="127.0.0.1")
    monkeypatch.setattr(bmc, "REDFISH_PORT", device.port)
    with db.get() as conn:
        assert "tls_pin" not in systems.accesses(conn, sid)["bmc"]["opts"]
    assert target(open_console(admin, sid).text) == "https://127.0.0.1:{}/redfish/Muster0001Schluessel.IKVM".format(device.port)
    with db.get() as conn:
        entry = systems.accesses(conn, sid)["bmc"]
    assert entry["opts"].get("tls_pin") and entry["opts"].get("protocol", "ipmi") == "ipmi" and entry["port"] == 623
    # ein anderes Gerät unter derselben Adresse bekommt das Passwort nicht
    with db.get() as conn:
        conn.execute("UPDATE accesses SET options=json_set(options, '$.tls_pin', 'ab' || substr(json_extract(options, '$.tls_pin'), 3)) "
                     "WHERE system_id=?", (sid,))
    before = device.attempts
    r = open_console(admin, sid)
    assert r.status_code == 502 and "anderes Zertifikat" in r.text and device.attempts == before
    # ohne Zugang gibt es die Seite des Servers nicht
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    assert open_console(admin, sid).status_code == 404


def test_adresse_der_konsole_pruefen():
    good = ("/redfish/Erfunden01Muster.IKVM", "/redfish/a-b_c/d.IKVM", "/x.IKVM")
    bad = ("", "redfish/x.IKVM", "/redfish/.IKVM", "/redfish/x.IKVM/", "/redfish/x.ikvm", "/redfish/../x.IKVM", "/redfish/x.IKVM#teil",
           "/\\anderswo/x.IKVM", "/redfish/x%2e.IKVM")
    assert all(redfish.IKVM_URI.fullmatch(uri) for uri in good)
    assert not any(redfish.IKVM_URI.fullmatch(uri) for uri in bad)
