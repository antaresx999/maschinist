"""Wake-on-LAN: ein Gerät über das Netz einschalten.

Das «magische Paket» sind sechs Bytes 0xFF und sechzehnmal die Hardware-Adresse der Netzwerkkarte. Es geht als
Rundruf ins Netz; die Karte des ausgeschalteten Geräts erkennt ihre Adresse darin und schaltet das Gerät ein. Das
gelingt nur, wenn Maschinist im selben Netz steht wie das Gerät (oder der Router Rundrufe dorthin weiterreicht) und
das Gerät das Wecken erlaubt.
"""
import ipaddress
import re
import socket

MAC = re.compile(r"[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}", re.I)
PORT = 9
REPEAT = 3


def clean_mac(text):
    """«00-11-32-AA-BB-CC» -> «00:11:32:aa:bb:cc»; was keine Hardware-Adresse ist -> ''."""
    text = (text or "").strip()
    if not MAC.fullmatch(text):
        return ""
    digits = re.sub(r"[^0-9a-fA-F]", "", text).lower()
    if digits in ("0" * 12, "f" * 12):
        return ""
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def packet(mac):
    mac = clean_mac(mac)
    if not mac:
        raise ValueError("keine Hardware-Adresse")
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def targets(address=""):
    """Wohin das Paket geht: als Rundruf ins eigene Netz – und, wenn die Adresse des Geräts eine IPv4-Adresse ist,
    auch an den Rundruf seines Netzes (angenommen mit 24 Bit) und an das Gerät selbst."""
    found = [("255.255.255.255", PORT)]
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return found
    if ip.version == 4:
        found.append((str(ipaddress.ip_network("{}/24".format(ip), strict=False).broadcast_address), PORT))
        found.append((str(ip), PORT))
    return found


def send(mac, where=None):
    """Schickt das Paket an jedes Ziel (mehrmals – es gibt keine Antwort, an der man das Ankommen sähe).
    Gibt zurück, an wie viele Ziele es hinausging; wirft ``OSError``, wenn es an keines ging."""
    data, sent, last = packet(mac), 0, None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for target in where or targets():
            try:
                for _ in range(REPEAT):
                    sock.sendto(data, target)
                sent += 1
            except OSError as exc:
                last = exc
    if not sent:
        raise last or OSError("kein Ziel")
    return sent
