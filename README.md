# Maschinist

Überwachung und Fernwartung für die eigenen Server: Hardware über den Verwaltungsanschluss (IPMI), Betriebssystem
und Updates über SSH, dazu die Anwendungen, die darauf laufen. Bedient wird es im Webbrowser – auf Deutsch,
Italienisch, Französisch oder Englisch.

> **Stand: im Aufbau.** Gebaut sind das Gerüst (E0: Anmeldung, Benutzer mit Rechten je Modul, vier Sprachen, zweiter
> Faktor, Übersicht, Installer) und die Grundlage (E1: Systeme mit Gruppen und Zugängen, verschlüsselte
> Zugangsdaten, Protokoll der Eingriffe, Zeitgeber und Aufträge, Sicherung mit Borg). Vom Modul IPMI ist das Lesen
> gebaut (E2: Zustand, Sensoren, Netzteile, Stromaufnahme, Ereignisse, Hardware, Verlauf), über IPMI oder über
> Redfish – geprüft gegen nachgestellte BMC und an Supermicro-Platinen der Baureihen X12 und X13 –, dazu das Schalten
> und Einstellen (E3), der Watchdog mit Meldungen über E-Mail und Gotify (E4) die Textkonsole im Browser (E5) und der Absprung in die grafische Konsole des BMC (E6, Stufe 1). Vom Modul Systeme ist das
> Lesen von Linux-Servern über SSH gebaut (E7), das Einspielen von Updates – an einem Server und nach Plan an mehreren (E8) – das Lesen einer Synology über SNMP (E9, Teil 1), das Überwachen und Schalten von Anwendungen, ihre Konfigurationsdateien und eigene Aktionen (E11), Vorlagen dafür (E12) und die Übersicht über alle Systeme (E14). Die übrigen Module zeigen vorerst, was geplant ist – siehe
> [docs/konzept.md](docs/konzept.md).

## Was es einmal kann

| Modul | Inhalt |
|---|---|
| IPMI | Fernwartung über IPMI 2.0: Temperaturen, Lüfter, Netzteile, Stromaufnahme, Ereignisprotokoll; ein, aus, Reset; Textkonsole und grafische Konsole im Browser |
| Systeme | Linux-Server über SSH: Auslastung, ausstehende Updates anzeigen und einspielen, Neustart; Watchdog mit Meldungen und automatischen Eingriffen |
| Anwendungen | Anwendungen überwachen, neu starten und einstellen; eine Anwendung samt ihren Einstellmöglichkeiten als Vorlage speichern und wiederverwenden |

Die **Übersicht** ist die Startseite: je System eine Karte mit dem, was sein BMC, sein Betriebssystem, das Gerät über
SNMP, die Erreichbarkeit und seine Anwendungen zuletzt gemeldet haben – was Befund hat, steht vorn. Dazu Kennzahlen,
die offenen Störungen, die nächsten Läufe der Update-Pläne und die letzte Sicherung. Jeder sieht nur, was er auch im
Modul sehen darf.

## Installieren

Auf Debian 12 oder neuer (x64 oder ARM, auch Raspberry Pi OS), als root:

```bash
git clone https://github.com/antaresx999/maschinist.git && cd maschinist && ./deploy/install.sh
```

Das Skript richtet den Dienst `maschinist` ein (Programm in `/opt/maschinist`, Daten in `/var/lib/maschinist`,
Einstellungen in `/etc/maschinist.env`) und nennt am Ende Adresse und erstes Administrator-Konto.

Aktualisieren: `git pull && ./deploy/install.sh` – Daten und Einstellungen bleiben erhalten.

Maschinist gehört ins interne Netz, nicht ins Internet. Steht ein Reverse Proxy mit HTTPS davor, in
`/etc/maschinist.env` `MASCHINIST_COOKIE_SECURE=1` setzen.

Maschinist sollte nicht allein auf einem Server laufen, den er überwacht: Fällt dieser aus, meldet niemand etwas.
Ein Raspberry Pi oder ein kleiner eigener Rechner genügt.

## Benutzer und Rechte

Administratoren legen unter «Benutzer» Konten an und vergeben je Modul eines von drei Rechten: kein Zugriff, lesen
oder schreiben. Administratoren selbst dürfen überall schreiben. Wer ein Modul nicht sehen darf, findet es weder im
Menü noch auf der Übersicht.

## Systeme und Zugänge

Unter «Systeme und Zugänge» erfassen Administratoren die Server und Geräte, ordnen sie in Gruppen und tragen die
Zugänge ein – vorerst den zum Verwaltungsanschluss (BMC, IPMI); weitere Arten kommen mit ihren Modulen.

Zugangsdaten liegen verschlüsselt in der Datenbank (AES-256-GCM). Der Schlüssel dazu steht in einer eigenen Datei,
`vault.key` im Datenordner, die nur der Dienst lesen kann. Das schützt eine kopierte Datenbank – nicht vor
jemandem, der auf dem Rechner von Maschinist Root ist. Ein gespeichertes Passwort zeigt Maschinist nie wieder an.

## IPMI

Hat ein System einen Zugang zum BMC, fragt Maschinist ihn jede Minute ab und zeigt unter «IPMI»: ob der Server
läuft, Temperaturen, Lüfter und Spannungen mit ihren Grenzwerten, den Zustand der Netzteile, die Stromaufnahme
(wo das Gerät sie nennt), das Ereignisprotokoll des Geräts sowie Typ, Seriennummern und Firmware. Jeder Messwert hat
einen Verlauf: jede Messung zwei Tage lang, Mittel über fünf Minuten einen Monat, Mittel über eine Stunde zwei Jahre.

Maschinist spricht nicht selbst IPMI, sondern ruft das Programm `ipmitool` auf (der Installer richtet es ein). Was
Maschinist abfragt, lässt sich darum auf der Befehlszeile nachstellen:

```bash
IPMI_PASSWORD='…' ipmitool -I lanplus -H <adresse-des-bmc> -U <benutzer> -E -L OPERATOR sensor
```

Dieselbe Zeile mit `chassis status`, `sdr type "Power Supply"`, `dcmi power reading`, `sel elist`, `mc info` oder
`fru print 0` statt `sensor` zeigt die übrigen Abfragen. Der BMC braucht dafür IPMI über das Netz (UDP-Port 623)
und einen Benutzer für Maschinist; die Rolle «Operator» genügt. Die BMC gehören in ein eigenes Verwaltungsnetz.

### Schalten

Wer am Modul IPMI das Recht «schreiben» hat, schaltet einen Server von dessen Seite aus: einschalten, herunterfahren,
hart ausschalten, Reset, aus und wieder ein. Dazu das Startgerät für den nächsten Start (Platte, Netzwerk, CD,
BIOS-Einstellungen), die Lampe zum Auffinden im Schrank und – über Redfish – das Zurücksetzen des Gehäusekontakts.

Jeder Befehl verlangt eine Bestätigung; was den Server anhält, verlangt den eingetippten Namen des Systems. Jeder
Befehl steht im Protokoll, auch ein abgewiesener. Der Benutzer am BMC braucht dafür mindestens die Rolle «Operator».

### Einstellen

Auf der Seite eines Servers steht auch, wie der BMC eingestellt ist: die Betriebsart der Lüfter (bei Supermicro), das
Verhalten nach einem Stromausfall (über IPMI) und das Netzwerk des BMC. Wer schreiben darf, ändert Lüfter und
Stromverhalten und leert das Ereignisprotokoll des Geräts. Das Netzwerk des BMC zeigt Maschinist nur an – wer es
ändert, kann sich aussperren.

Bei Supermicro gibt es die Einstellung «SMC RAKP». Ist sie am BMC eingeschaltet, lehnt er die Anmeldung gewöhnlicher
IPMI-Programme ab (ipmitool meldet «RAKP 2 HMAC is invalid»), auch mit richtigem Passwort. Dann entweder «SMC RAKP» am
BMC ausschalten oder den Weg über Redfish wählen; über Redfish zeigt Maschinist an, wie die Einstellung steht.

### Redfish statt IPMI

Je Zugang lässt sich der Weg zum BMC wählen. **Redfish** nutzt die Web-Schnittstelle des BMC über HTTPS (Port 443),
mit demselben Benutzer und Passwort – für BMC, die IPMI über das Netz nicht oder nicht zuverlässig anbieten. Es
liefert dieselben Werte, dazu Prozessor, Arbeitsspeicher und ein Ereignisprotokoll mit lesbaren Texten.

Das Zertifikat eines BMC ist fast immer selbst ausgestellt. Maschinist merkt sich darum beim ersten Mal seinen
Fingerabdruck und sendet das Passwort später nur einem Gerät, das dasselbe Zertifikat zeigt. Wird das Zertifikat
erneuert, speichert man den Zugang neu.

Lehnt ein BMC die Anmeldung ab, nennt Maschinist den Grund und versucht es von selbst erst nach einer Viertelstunde
wieder: Ein BMC sperrt ein Konto nach wenigen Fehlversuchen.

## Textkonsole

Auf der Seite eines Servers öffnet «Textkonsole» dessen serielle Konsole im Browser – über den BMC (IPMI 2.0,
Serial over LAN), also auch dann, wenn das Betriebssystem nicht läuft. Bei Supermicro erscheinen dort auch der
Start und das BIOS.

- Die Konsole läuft immer über IPMI (UDP-Port 623), mit Benutzer und Passwort des Zugangs – auch wenn Maschinist
  den BMC sonst über Redfish liest.
- Wer das Recht «schreiben» am Modul IPMI hat, sieht dieselbe Konsole. Öffnen und Trennen stehen im Protokoll; was
  getippt wird, nicht.
- Die Sitzung läuft in Maschinist weiter, wenn man die Seite schliesst; nach zehn Minuten ohne Zuschauer wird sie
  getrennt.
- Die Konsole öffnet sich in einem neuen Fenster, das nur sie und ihre Befehle zeigt, und füllt es; feste Grössen (etwa 80 × 24 für das BIOS) lassen sich
  wählen. «Grösse an die Shell senden» teilt Linux die Grösse mit, damit auch vi oder top das ganze Fenster nutzen.
- Zu sehen ist nur, was der Server auf seine serielle Schnittstelle ausgibt. Was dafür im BIOS und in Linux
  einzustellen ist, steht in der Anleitung (das Fragezeichen im Fenster der Konsole).

Im Browser zeichnet [xterm.js](https://xtermjs.org) das Terminal (MIT-Lizenz, mitgeliefert unter
`app/static/xterm/`). Daneben führt «Weboberfläche des BMC» in die Oberfläche des Herstellers.

## Grafische Konsole

«Grafische Konsole» öffnet Bild, Tastatur und Maus des Servers – in der Konsole, die der BMC selbst im Browser
mitbringt. Maschinist holt dafür über Redfish eine Adresse, die einen Schlüssel für genau eine Sitzung trägt, und
schickt den Browser in einem neuen Fenster dorthin: ohne Anmeldung am BMC und ohne Umweg durch die Oberfläche des
Herstellers.

Das geht bei BMC, die eine solche Adresse herausgeben – bisher neuere Supermicro-Platinen (gelesen an den Baureihen
X12 und X13). Der Browser muss den BMC selbst erreichen und dessen Zertifikat annehmen; das Bild läuft nicht über
Maschinist. Wer die Konsole öffnet, steht im Protokoll.

## Systeme: Linux-Server über SSH

Maschinist liest das Betriebssystem der Server über SSH: Betriebssystem und Kernel, Laufzeit, Last, Prozessor,
Arbeitsspeicher, Platten, fehlgeschlagene Dienste, ausstehende Updates (zuerst `apt`) und ob ein Neustart nötig
ist – jede Minute, mit Verlauf.

Maschinist meldet sich dafür **nicht als root** an und kennt kein Passwort der Server. Es hat ein eigenes
Schlüsselpaar; auf dem Server ist der Schlüssel an ein einziges Programm gebunden, `maschinist-lesen`, das nur liest.
Was Maschinist auf einem Server tun kann, legt also der Server fest. Einrichten in drei Schritten, unter «Systeme und
Zugänge» beim System:

1. **Server einrichten:** Maschinist zeigt die Befehle für den Server – Benutzer anlegen, das Programm holen, den
   Schlüssel hinterlegen. Das Programm liegt unter [app/static/maschinist-lesen.sh](app/static/maschinist-lesen.sh).
2. **Schlüssel des Servers bestätigen:** Maschinist ruft ihn ab und zeigt den Fingerabdruck; verglichen wird mit dem,
   was der Server selbst nennt. Ohne Bestätigung verbindet sich Maschinist nicht, und zeigt der Server später einen
   anderen Schlüssel, auch nicht.
3. **Verbindung prüfen.**

### Updates einspielen

Ab Werk kann Maschinist auf einem Server nur lesen. Gibt der Server es frei (vierter Schritt beim Zugang), kann es
dort die Paketlisten neu laden, Updates einspielen und den Server neu starten. Drei Läufe: alle Updates (ohne Pakete
zu entfernen), nur Sicherheitsupdates, oder vollständig – auch das, was apt sonst zurückhält, weil dafür andere Pakete
entfernt oder ersetzt werden müssen.

- Die Freigabe ist eine sudo-Regel für genau ein Programm, [app/static/maschinist-pflegen.sh](app/static/maschinist-pflegen.sh),
  das als root läuft und nur diese Aufträge kennt. Maschinist nennt beim Einrichten seine Prüfsumme.
- Einspielen und Neustart verlangen den eingetippten Namen des Systems und stehen im Protokoll.
- Ein Update läuft auf dem Server als eigener Dienst und zu Ende, auch wenn die Verbindung abbricht. Die Ausgabe
  läuft im Browser mit. Eigene Konfigurationsdateien bleiben; unter Proxmox läuft `dist-upgrade`.
- Nach jedem gelungenen Einspielen räumt der Server auf: Pakete, die niemand mehr braucht (etwa alte Kernel), und
  veraltete Paketdateien fallen weg (`autoremove`, `autoclean`). «Aufräumen» gibt es auch als eigenen Lauf.
- Einzelne Pakete lassen sich je Server sperren (`apt-mark hold`); ein gesperrtes spielt kein Lauf ein.
- Neu gestartet wird nie von selbst – ausser in einem Update-Plan, der es ausdrücklich erlaubt.

### Update-Pläne

Ein Plan aktualisiert mehrere Server nacheinander, in fester Reihenfolge – auf Knopfdruck oder nach Zeitplan
(Wochentage, Uhrzeit, Wartungsfenster). Je Server läuft dasselbe wie von Hand, mit eigener Ausgabe.

- Scheitert ein Server, hält der Plan an; wahlweise macht er mit dem nächsten weiter.
- Nach dem Ende des Wartungsfensters beginnt er keinen weiteren Server.
- Erlaubt der Plan den Neustart und verlangt ihn der Server, startet der Plan ihn neu und wartet, bis er wieder
  antwortet, bevor der nächste drankommt.
- Das Ergebnis geht auf Wunsch an die Kanäle für Meldungen: nie, nur bei einem Fehler oder immer.

### Geräte über SNMP: Synology

Geräte ohne BMC und ohne SSH liest Maschinist über SNMP Version 3 – zuerst die Synology: Zustand von System, Netzteil
und Lüftern, Platten, Speicherpools, Volumes, Auslastung. Beim System gibt es dafür den Zugang «SNMP».

- Gelesen wird nur, mit dem Programm `snmpbulkwalk` (net-snmp). Benutzer und Passwörter stehen dabei nie auf der
  Befehlszeile.
- Maschinist übernimmt das Urteil des Geräts: Ein beeinträchtigter Pool oder eine ausgefallene Platte wird zur
  Störung und geht an die Kanäle für Meldungen.
- Ein Update des Betriebssystems wird nur gemeldet.
- Ein ausgeschaltetes Gerät lässt sich über Wake-on-LAN wecken, wenn Maschinist im selben Netz steht.

## Anwendungen

Eine Anwendung ist ein Dienst auf einem System, eine Adresse, die antworten soll – oder beides. Maschinist prüft
jede Minute, ob der Dienst bei systemd läuft und ob die Adresse richtig antwortet (Status, erwarteter Text,
Antwortzeit, Gültigkeit des Zertifikats); stimmt etwas nicht, entsteht eine Störung mit Meldung.

- **Schalten:** starten, stoppen, neu starten, neu laden – und die letzten Zeilen des Protokolls lesen.
- **Der Server bestimmt, was geschaltet werden darf:** Sein Administrator trägt die Dienste in
  `/etc/maschinist/dienste` ein, je Zeile einen. Was dort nicht steht, fasst das Programm auf dem Server nicht an.
  Lesen geht ohne Freigabe.
- **Rechte:** Anlegen dürfen nur Administratoren; schalten und das Protokoll lesen verlangt Schreibrecht am Modul.
- **Konfigurationsdateien:** Administratoren lesen und bearbeiten die Dateien einer Anwendung im Browser. Vor dem
  Schreiben zeigt Maschinist den Unterschied zur Fassung auf dem Server; geschrieben wird nur, wenn die Datei dort
  noch so ist, wie sie gelesen wurde. Maschinist behält die letzten 30 Fassungen (verschlüsselt) und kann jede
  zurückschreiben. Auf Wunsch startet es danach den Dienst neu – kommt er nicht hoch, spielt es die bisherige Fassung
  zurück.
- **Eigene Aktionen:** Knöpfe für Befehle, die der Server festlegt – etwa «Zwischenspeicher leeren». Maschinist nennt
  dem Server nur den Namen der Aktion.
- **Updates der Anwendung:** Eine Aktion läuft auf dem Server als eigener Dienst, bis zu zwei Stunden, und ihre Ausgabe
  läuft im Browser mit. Eine Anwendung nennt die Aktion, die sie aktualisiert, und die, die prüft, ob ein Update
  bereitsteht (Rückgabe 0: aktuell, 10: Update steht bereit); Maschinist prüft einmal am Tag. Ein Update-Plan nimmt
  die Anwendungen auf Wunsch nach dem Betriebssystem und wartet, bis Dienst und Adresse wieder antworten.
- **Auch hier bestimmt der Server:** Dateien stehen in `/etc/maschinist/dateien` (je Zeile ein ganzer Pfad), Aktionen
  in `/etc/maschinist/aktionen` (je Zeile ein Name und der Befehl dazu). Beide Listen gehören root; was nicht darin
  steht, liest, schreibt und startet das Programm auf dem Server nicht.
- **Vorlagen:** Eine Vorlage beschreibt eine Anwendung einmal – Dienst, Adresse, erwarteter Text – mit Platzhaltern
  wie `{adresse}` oder `{port}`. Beim Anwenden wählt man das System und füllt die Parameter aus. Vorlagen lassen sich
  aus einer eingerichteten Anwendung speichern und als Datei (JSON) aus- und einlesen; einige allgemeine liegen bei
  (systemd-Dienst, Webdienst mit Prüfadresse, nginx, Apache, PostgreSQL, MariaDB, Docker). Eine Vorlage nennt auch
  Dateien und die Namen von Aktionen; Befehle enthält sie nicht.

### Beispiel: eine Anwendung mit eigenem Update-Skript

Der Befehl einer Aktion steht auf dem Server, am besten als kleines eigenes Skript, das root gehört. Zwei Beispiele –
vor dem ersten Lauf nach Zeitplan einmal von Hand auslösen und die Ausgabe ansehen:

**mailcow** (in Docker, Verzeichnis `/opt/mailcow-dockerized`):

```sh
#!/bin/sh
# /usr/local/sbin/mailcow-update – ohne --force fragt das Skript nach und tut ohne Konsole nichts
cd /opt/mailcow-dockerized || exit 1
exec ./update.sh --force
```

```sh
#!/bin/sh
# /usr/local/sbin/mailcow-update-pruefen – update.sh --check: 0 = Update steht bereit, 3 = aktuell
cd /opt/mailcow-dockerized || exit 1
./update.sh --check
case $? in 0) exit 10 ;; 3) exit 0 ;; *) exit 1 ;; esac
```

Beide Skripte müssen root gehören und ausführbar sein – sonst meldet der Lauf «Permission denied»:

```
chown root:root /usr/local/sbin/mailcow-update /usr/local/sbin/mailcow-update-pruefen
chmod 755 /usr/local/sbin/mailcow-update /usr/local/sbin/mailcow-update-pruefen
```

In `/etc/maschinist/aktionen` stehen dann die Zeilen `mailcow-update /usr/local/sbin/mailcow-update` und
`mailcow-pruefen /usr/local/sbin/mailcow-update-pruefen`.

**Ein Dienst mit einem Update-Befehl** (etwa ein Container der Proxmox-Hilfsskripte, in dem root `update` eingibt):
die Zeile `app-update /usr/bin/update`. Solche Skripte werden bei jedem Aufruf aus dem Netz geladen und können bei
einem grossen Versionssprung eine Konsole verlangen – dann brechen sie ohne Konsole ab, und der Sprung bleibt Handarbeit.

## Störungen und Meldungen

Maschinist prüft jede Minute, ob die BMC antworten und wie es den Servern geht – auch den Linux-Servern über SSH
(antwortet nicht, Platte voll, Dienst fehlgeschlagen) und den Geräten über SNMP; auf Wunsch auch, ob ein System auf
Ping antwortet und ob seine Ports offen sind (einzustellen beim System). Hält ein schlechter Zustand mehrere
Messungen in Folge an, entsteht eine **Störung**. «Störungen» zeigt die offenen und die beendeten.

Unter «Meldungen» richten Administratoren ein, wohin Störung und Entwarnung gehen:

- **E-Mail:** Mailserver (SMTP) mit STARTTLS, TLS oder unverschlüsselt, mit oder ohne Anmeldung.
- **Gotify:** Adresse des Servers und der Schlüssel einer Anwendung, die man in Gotify unter «Apps» anlegt.

Jeder Kanal hat eine **Probe-Meldung**: Sie geht sofort hinaus und nennt, wenn es nicht klappt, den Grund in den
Worten des Dienstes. Scheitert später eine Meldung, versucht Maschinist es über gut vier Stunden wieder.

Dazu einstellbar: die Regeln (ein oder aus, nach wie vielen Messungen, wie schwer), die Schwellen (ab wann eine
Platte, der Arbeitsspeicher oder die Last auffällt), eine Ruhezeit, in der nur Kritisches hinausgeht, die
Wiederholung für kritische Störungen, die andauern, und je System eine Wartung, während der keine Meldung
hinausgeht.

**Dienste neu starten:** Bei einem fehlgeschlagenen Dienst auf einem Linux-Server gibt es den Knopf «Neu starten».
Je System lässt sich einschalten, dass Maschinist das von selbst tut – je Dienst höchstens einmal in der Stunde und
dreimal am Tag, mit Eintrag im Protokoll und Meldung. Andere Eingriffe löst Maschinist nie von selbst aus.

**Lebenszeichen:** Fällt Maschinist selbst aus, meldet niemand etwas. Darum kann es regelmässig eine fremde Adresse
aufrufen, die Alarm schlägt, wenn der Aufruf ausbleibt – etwa einen «Push»-Monitor in Uptime Kuma.

## Protokoll und Aufträge

Jeder Eingriff steht im Protokoll: wer, wann, an welchem System, mit welchem Ergebnis – auch Anmeldungen, misslungene
Anmeldungen und Änderungen an Benutzern. Die Einträge lassen sich weder ändern noch löschen; die Datenbank selbst
weist das ab.

Arbeit, die länger dauert als ein Klick, läuft als Auftrag im Hintergrund; «Aufträge» zeigt Stand und Ausgabe.
Maschinist läuft als ein einziger Prozess – der Dienst darf nicht mit mehreren Arbeitern (`--workers`) gestartet
werden, sonst liefe die Hintergrundarbeit mehrfach.

## Sicherung

Unter «Sicherung» richten Administratoren die tägliche Sicherung auf einen Borg-Server ein: Adresse des
Repositorys, eigener SSH-Schlüssel, Bestätigung des Servers, Zeitplan. Gesichert werden die Datenbank, der Schlüssel
des Tresors und die Einstellungsdatei. Das Archiv enthält damit die Zugangsdaten zu allen Systemen – Maschinist legt
das Repository verschlüsselt an und warnt bei einem unverschlüsselten. Zurückholen lässt sich jedes Archiv von
derselben Seite; der Stand davor bleibt als Kopie im Datenordner liegen.

Bewahre die Angaben für den Notfall (Adresse, Passphrase, Schlüssel des Repositorys) ausserhalb des Rechners auf.

## Zweiter Faktor

Unter «Mein Konto» schaltet jeder Benutzer einen zweiten Faktor ein: Die Anmeldung verlangt dann nach dem Passwort
einen Code aus einer Authenticator-App (TOTP). Beim Einrichten zeigt Maschinist einmal zehn
Wiederherstellungscodes – bewahre sie getrennt vom Telefon auf. Fehlt beides, setzt ein Administrator den zweiten
Faktor in der Benutzerverwaltung zurück.

Wer sich hier anmelden kann, kommt später auf alle Server. Für Administratoren ist der zweite Faktor darum
dringend empfohlen.

### Wenn sich niemand mehr anmelden kann

Auf dem Server, als root:

```bash
cd /opt/maschinist && runuser -u maschinist -- venv/bin/python -m app.rescue totp-off admin
```

Das schaltet den zweiten Faktor des Kontos `admin` aus. Mit `password admin` statt `totp-off admin` setzt derselbe
Befehl ein neues, zufälliges Passwort und zeigt es an. Liegt der Datenordner nicht in `/var/lib/maschinist`, gehört
`MASCHINIST_DATA=/pfad/zum/ordner` vor `venv/bin/python`.

## Entwickeln

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt -r requirements-test.txt
```

```bash
MASCHINIST_DATA=./data MASCHINIST_ADMIN_PASSWORD=ein-test-passwort venv/bin/uvicorn app.main:app --port 8126
```

```bash
venv/bin/python -m pytest -q
```

- Texte der Oberfläche stehen in `app/locale/<sprache>.json`. Ein Test prüft, dass keine Sprache einen Text auslässt.
- Änderungen an der Datenbank kommen als neuer Schritt ans Ende von `MIGRATIONS` in `app/db.py`.
- Zugangsdaten und Angaben zu eigenen Servern gehören nie ins Repository (Ordner `privat/` ist ausgenommen).

## Lizenz

GPL-3.0, siehe [LICENSE](LICENSE).
