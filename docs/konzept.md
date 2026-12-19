# Maschinist – Konzept

Stand: 12. Dezember 2026. Dieses Dokument hält fest, was das Programm können soll, was entschieden ist und in
welchen Etappen es entsteht.

## 1. Was Maschinist ist

Ein Werkzeug für den eigenen Serverraum: Es überwacht Server und die Anwendungen darauf, meldet Störungen und
greift ein – einschalten, neu starten, Updates einspielen, Einstellungen ändern. Bedient wird es im Webbrowser,
von jedem Gerät aus.

Maschinist kennt drei Wege zu einem Server:

- **am Betriebssystem vorbei** über den Verwaltungsanschluss der Hauptplatine (BMC, Protokoll IPMI 2.0) – der
  funktioniert auch, wenn der Server aus ist oder hängt;
- **ins Betriebssystem** über SSH – für Auslastung, Updates und Dienste;
- **von aussen** – antwortet der Server, antwortet die Anwendung?

## 2. Anforderungen

### Rahmen

| Nr. | Anforderung |
|---|---|
| R1 | Öffentlich auf GitHub, Open Source, GPL-3.0 |
| R2 | Zugriff über den Webbrowser, geräteunabhängig |
| R3 | Benutzerverwaltung: Recht je Modul (kein Zugriff, lesen, schreiben), dazu Administratoren |
| R4 | Läuft als Dienst unter Debian, ohne Docker (Docker später möglich) |
| R5 | Intel x64 und ARM, auch Raspberry Pi |
| R6 | Sprachen Deutsch, Italienisch, Französisch, Englisch |
| R7 | ~~Datendateien und PDF einlesen, SMB-Freigabe~~ – entfällt (Entscheid 4) |
| R8 | Sicherung und Wiederherstellung von Daten und Einstellungen (samt Benutzern) auf einen Borg-Server |

### Module

| Modul | Inhalt |
|---|---|
| Dashboard | Startseite. Zustand aller Systeme und Anwendungen auf einen Blick, offene Störungen, Absprung ins Modul. Gebaut (E14): je System eine Karte mit seinen Quellen – BMC, Betriebssystem, Gerät über SNMP, Erreichbarkeit, Anwendungen – und ihrem Urteil; gemessen wird dabei nichts, die Übersicht liest, was die Module zuletzt festgehalten haben |
| 1 IPMI | Fernwartung über IPMI 2.0 (drei Supermicro-Server; die Synology auf anderem Weg, siehe Entscheid 3). Kennzahlen je Server, Konsole (Text und Bild), Schalten (ein, aus, Reset …), wichtige Einstellungen des BMC |
| 2 Systeme | Beliebige Linux-Server mit Updates versorgen; dasselbe für Windows, soweit möglich (entfällt, Entscheid 22). Watchdog für Server |
| 3 Anwendungen | Anwendungen auf einem Server überwachen, neu starten, Parameter und Konfiguration ändern. Eine Anwendung samt ihren Einstellmöglichkeiten lässt sich als Vorlage speichern und wiederverwenden |

Weitere Module folgen; Vorschläge stehen in Abschnitt 6.

## 3. Entscheide

| Nr. | Entscheid | Datum |
|---|---|---|
| 1 | Name **Maschinist**; Ordner, Repository und Dienst heissen `maschinist` | 2026-12-12 |
| 2 | Zugriff auf die Server **zuerst ohne Agent über SSH**. Der Aufbau bleibt so, dass später ein Agent dazukommen kann (siehe «Zugänge») | 2026-12-12 |
| 3 | Die **Synology DS1823xs+** hat keinen IPMI-Anschluss. Sie wird über SSH, SNMP und die Schnittstelle von DSM eingebunden, eingeschaltet über Wake-on-LAN – mit allem, was das Modell hergibt | 2026-12-12 |
| 4 | **Kein Einlesen von Dateien, keine SMB-Freigabe** (R7 stammt aus der Vorlage des Haushaltsbuchs). Vorlagen für Anwendungen lassen sich im Browser als Datei aus- und einlesen | 2026-12-12 |
| 5 | Maschinist bekommt neben der Textkonsole eine **grafische Konsole im Browser** (Bild, Tastatur, Maus), als eigene Etappe nach der Textkonsole. Grund: Die Konsole in der Oberfläche von Supermicro ist umständlich und läuft nicht in Firefox | 2026-12-12 |
| 6 | **Eigenständig**, Technik wie Fünfliber: Python, FastAPI, SQLite, Seiten vom Server, systemd. Das Gerüst (Anmeldung, Benutzer, Rechte, Sprachen, zweiter Faktor, Installer, CI) ist von dort übernommen – gleiche Lizenz, gleicher Autor, erprobt auf x64 und ARM | 2026-12-12 |
| 7 | IPMI läuft über das Programm **`ipmitool`**, nicht über eine Python-Bibliothek. Gründe: Es ist das Programm, mit dem die Hersteller ihre Geräte beschreiben; jeder Aufruf lässt sich auf der Befehlszeile nachstellen, wenn ein Gerät anders antwortet als erwartet; Debian liefert es für x64 und ARM. Die Bibliothek `pyghmi` wäre der andere Weg gewesen – ihr nachgestellter BMC kennt aber weder Sensoren noch Ereignisse, und ihr Verhalten an Supermicro-Platinen liess sich hier nicht prüfen. Die Anbindung steckt in einer Datei (`app/ipmi.py`) und lässt sich tauschen | 2026-12-12 |
| 8 | Neben IPMI liest Maschinist einen BMC auch über **Redfish** (HTTPS), wählbar je Zugang. Anlass: Der BMC einer Platine der Baureihe X13 nimmt ein Konto über seine Web-Schnittstelle an, lehnt dasselbe Konto über IPMI aber ab. Redfish liefert dieselben Werte, dazu Prozessor, Arbeitsspeicher und ein Ereignisprotokoll mit lesbaren Texten. IPMI bleibt der Weg für ältere BMC ohne Redfish | 2026-12-12 |
| 9 | Meldungen gehen zuerst über **E-Mail und Gotify** hinaus (Antwort auf die frühere Frage 5). Weitere Kanäle – ntfy, Telegram, Webhook – lassen sich später ergänzen; der Aufbau (Kanal, Ausgang mit erneutem Versuch) ist für alle derselbe | 2026-12-12 |
| 10 | Die Textkonsole läuft über `ipmitool sol activate` an einem Pseudo-Terminal; im Browser zeichnet **xterm.js** (MIT, mitgeliefert unter `app/static/xterm/`, unverändert, mit Prüfsumme). Die Ausgabe geht als Ereignisstrom (Server-Sent Events) zum Browser, die Eingabe als gewöhnliche Anfrage zurück – ohne WebSocket, also ohne weitere Bibliothek und ohne besondere Einstellung an einem vorgeschalteten Proxy | 2026-12-13 |
| 11 | Die grafische Konsole kommt in Stufen. **Stufe 1 (gebaut):** Neuere Supermicro-BMC geben über Redfish eine Adresse ihrer eigenen Konsole im Browser heraus, mit einem Schlüssel für genau eine Sitzung. Maschinist holt sie und schickt den Browser dorthin – ohne Anmeldung am BMC und ohne Umweg durch die Oberfläche des Herstellers. Das ist wenig Code, hängt an keiner Bildkodierung und zeigt zuerst, ob die Konsole des Herstellers im eigenen Browser taugt. Durchreichen durch Maschinist oder ein eigener Betrachter (noVNC) folgen nur, wenn Stufe 1 nicht genügt | 2026-12-13 |
| 12 | Bei der grafischen Konsole **bleibt es bei Stufe 1** (Absprung in die Konsole des BMC). Sie öffnet sich am echten Gerät in einem neuen Fenster und lässt sich bedienen; der Hinweis des Herstellers zur Videoaufzeichnung wird hingenommen. Durchreichen und eigener Betrachter werden nicht gebaut | 2026-12-13 |
| 13 | Auf den Servern meldet sich Maschinist als **eigener Benutzer mit fester Befehlsliste** an, nicht als Root (Antwort auf Frage 6). Durchgesetzt wird das auf dem Server: Der Schlüssel von Maschinist ist in `authorized_keys` an ein einziges Programm gebunden (`maschinist-lesen`), das nur die Aufträge annimmt, die in ihm stehen. Für Updates (E8) und Konfigurationsdateien (E11) kommen einzelne Freigaben dazu. Damit entfällt das freie **SSH-Terminal**: Ein Benutzer, der nur ein Programm starten darf, hat keine Shell. Eine Shell gibt es über die Textkonsole (E5) | 2026-12-13 |
| 14 | SSH läuft über das Programm `ssh` (OpenSSH), nicht über eine Python-Bibliothek – aus demselben Grund wie bei ipmitool (Entscheid 7): Jeder Aufruf lässt sich auf der Befehlszeile nachstellen, und der Installer bringt das Programm schon mit. Der private Schlüssel liegt verschlüsselt in der Datenbank und steht nur für die Dauer eines Aufrufs als Datei da | 2026-12-13 |
| 15 | Was Maschinist an einem Server **ändern** darf, gibt der Server eigens frei: ein zweites Programm, `maschinist-pflegen`, das als root läuft und nur seine Aufträge kennt (Paketlisten laden, Updates einspielen, Stand eines Laufs, Neustart). Aufgerufen wird es über eine sudo-Regel, die dem Benutzer von Maschinist genau dieses eine Programm erlaubt; `maschinist-lesen` bleibt der einzige Eingang über SSH und reicht nur weiter, was in seiner Liste steht. Ohne die Freigabe kann Maschinist auf dem Server nur lesen. Ein Update läuft auf dem Server als eigener Dienst von systemd und zu Ende, auch wenn die Verbindung abbricht | 2026-12-13 |
| 16 | Nach jedem gelungenen Einspielen **räumt der Server auf** (`apt-get autoremove` und `autoclean`) – so hat es der Nutzer entschieden (2026-12-13), nachdem auf einem Raspberry Pi alte Kernel liegen blieben. «Alle Updates einspielen» entfernt damit weiterhin kein Paket, das noch gebraucht wird, wohl aber, was als Abhängigkeit kam und niemand mehr braucht. Daneben gibt es «Aufräumen» als eigenen Lauf |
| 17 | SNMP läuft über das Programm `snmpbulkwalk` (net-snmp), nicht über eine Python-Bibliothek – aus demselben Grund wie bei ipmitool und ssh (Entscheide 7 und 14): Jede Abfrage lässt sich auf der Befehlszeile nachstellen. Nur **Version 3**, mit Passwort und Verschlüsselung; die älteren Versionen kennen nur ein Kennwort im Klartext. Benutzer und Passwörter stehen nie auf der Befehlszeile, sondern für die Dauer des Aufrufs in einer Datei, die nur der Dienst lesen darf. Maschinist liest über SNMP nur |
| 18 | **Von selbst** löst Maschinist genau einen Eingriff aus: einen fehlgeschlagenen Dienst auf einem Linux-Server neu starten – so hat es der Nutzer entschieden (2026-12-13). Ab Werk aus, je System einzuschalten; je Dienst höchstens einmal in der Stunde und dreimal in 24 Stunden, nie während einer Wartung; jeder Versuch im Protokoll und als Meldung. Das Programm auf dem Server startet nur Dienste neu, die wirklich fehlgeschlagen sind. Einen Server von selbst neu starten oder über den BMC zurücksetzen wird **nicht** gebaut: Fällt nur das Netz zwischen Maschinist und den Servern aus, sähe es aus, als stünden alle |
| 19 | **Anwendungen:** Welche Dienste Maschinist schalten darf, bestimmt der Server – nicht Maschinist. Der Administrator eines Servers trägt sie dort in `/etc/maschinist/dienste` ein; was nicht darin steht, schaltet das Programm auf dem Server nicht und liest dessen Protokoll nicht, was auch immer Maschinist verlangt. Lesen (Zustand eines Dienstes) geht ohne Freigabe. Damit bleibt es bei der festen Befehlsliste aus Entscheid 13 und 15: Frei wählbare Befehle aus Vorlagen, wie sie der erste Plan vorsah, gibt es nicht – wer die Datenbank von Maschinist in die Hand bekäme, hätte sonst root auf allen Servern |
| 20 | **Konfiguration und eigene Aktionen** von Anwendungen werden gebaut – so hat es der Nutzer entschieden (2026-12-14). Es gilt derselbe Grundsatz wie in Entscheid 19: Der Server gibt frei, nicht Maschinist. Jede Datei, die Maschinist lesen und schreiben darf, und jede Aktion samt ihrem Befehl steht in einer Liste auf dem Server, die root gehört; Maschinist löst eine Aktion nur über ihren Namen aus und kann den Befehl nicht ändern. Maschinist merkt sich jede Fassung einer Datei, zeigt die Änderung vor dem Speichern und bietet den Rückweg. Bearbeiten und Auslösen nur für Administratoren. In Kauf genommen: Wer eine Konfigurationsdatei schreiben darf, kann bei vielen Diensten Befehle als dieser Dienst ausführen | 2026-12-14 |
| 21 | Die Synology wird von Maschinist **nicht heruntergefahren und nicht neu gestartet** (Antwort auf Frage 8). Es bleibt bei Lesen, Störungen und Wecken; bei Maschinist liegt kein Konto der Synology mit Administratorrechten | 2026-12-14 |
| 22 | **Windows entfällt** (Antwort auf Frage 7): Die Etappe E13 ist gestrichen, die Zugangsart «SSH (Windows)» wird nicht gebaut | 2026-12-14 |
| 23 | Rechte bleiben **je Modul** (kein Zugriff, lesen, schreiben) und für Administratoren; feiner je Gruppe von Systemen wird nicht gebaut (Antwort auf Frage 9) | 2026-12-14 |
| 24 | **Vorlagen** enthalten keine Befehle (Folge aus Entscheid 19): Sie beschreiben Dienst, Adresse und erwarteten Text einer Anwendung, mit Platzhaltern in geschweiften Klammern – `{adresse}` und `{system}` füllt Maschinist aus dem gewählten System, alle anderen sind Parameter der Vorlage und erscheinen beim Anwenden als Formular. Eine Anwendung aus einer Vorlage ist danach eine gewöhnliche Anwendung; spätere Änderungen an der Vorlage wirken nicht auf sie zurück. Was eingesetzt ist, wird geprüft wie eine Eingabe von Hand. Mitgelieferte Vorlagen liegen als Dateien bei und sind unveränderlich; anpassen heisst kopieren | 2026-12-14 |
| 25 | Vom Abschluss (E14) wird **das Dashboard** gebaut – so hat es der Nutzer entschieden (2026-12-14). Die Schnittstelle für einen Agenten und Docker als zweiter Weg der Installation bleiben zurückgestellt; der Aufbau lässt beides weiterhin zu (Entscheid 2, R4) | 2026-12-14 |
| 26 | **Updates von Anwendungen** laufen über ihre eigenen Aktionen – so hat es der Nutzer bestellt (2026-12-19), für Anwendungen, die ein eigenes Update-Skript mitbringen. Eine Aktion läuft auf dem Server als eigener Dienst (bis zwei Stunden, überlebt den Abbruch der Verbindung); eine Anwendung nennt, welche ihrer Aktionen sie aktualisiert und welche prüft, ob ein Update bereitsteht; ein Update-Plan nimmt die Anwendungen auf Wunsch nach dem Betriebssystem. Der Befehl bleibt Sache des Servers (Entscheid 20). Damit löst Maschinist zwei Dinge von selbst aus: die tägliche Prüfung und – im Plan, den der Nutzer anlegt – das Update. Entscheid 18 (kein Neustart, kein Reset von selbst) gilt unverändert | 2026-12-19 |

Vorschläge, noch nicht bestätigt:

| Nr. | Vorschlag | Grund |
|---|---|---|
| V2 | Der **zweite Faktor ist für Administratoren Pflicht**, und jeder Eingriff steht im Protokoll. Im Gerüst (E0) ist er vorhanden, aber freiwillig | Wer hier hineinkommt, kommt auf alle Server |
| V3 | Die **freie Befehlszeile** (SSH-Terminal mit dem Schlüssel von Maschinist) gibt es nur für Administratoren. Alle anderen lösen nur festgelegte Aktionen aus | Das Recht «schreiben» soll nicht «Root auf allen Servern» heissen |
| V4 | **Automatische Eingriffe** (Dienst neu starten, Server per IPMI zurücksetzen) sind ab Werk aus und werden je Regel eingeschaltet | Entschieden als Entscheid 18: nur der Dienst-Neustart, je System einzuschalten |

## 4. Aufbau

- **Ein Programm, eine Datenbank.** SQLite-Datei im Datenordner (`/var/lib/maschinist`). Das macht Sicherung und
  Umzug einfach und läuft auf einem Raspberry Pi.
- **Ein Prozess.** Der Dienst liefert die Seiten aus und erledigt daneben die Hintergrundarbeit: Messwerte holen,
  Regeln prüfen, Aufträge ausführen. Ein Zeitgeber stösst das an; lange Aufträge (ein Update-Lauf) stehen als
  Zeilen in der Datenbank, damit ihr Stand einen Neustart von Maschinist übersteht.
- **Nur Bibliotheken ohne eigenen Maschinencode**, wo es geht – damit die Installation auf x64 und ARM gleich läuft.
- **Seiten vom Server**, wenig eigenes JavaScript, keine Skripte von fremden Servern. Für die Konsolen braucht es
  ein Terminal (xterm.js) und einen Bildbetrachter (noVNC) im Browser; beide werden mitgeliefert, nicht
  nachgeladen.
- **Module** stehen in `app/modules.py`. Jede Seite prüft das Recht des Benutzers am Modul; Eingriffe verlangen
  das Recht «schreiben».
- **Sprachen** liegen als Dateien in `app/locale/`. Ein Test prüft, dass keine Sprache einen Text auslässt.
- **Änderungen an der Datenbank** kommen als neuer Schritt ans Ende der Liste in `app/db.py`; bestehende Schritte
  ändern sich nie.
- **Seitenbreite** wie in den anderen Projekten: `--page-width: min(2560px, 96vw)`.

### Systeme und Zugänge

Im Mittelpunkt steht das **System**: ein Server oder Gerät mit Name, Adresse, Gruppe und Stichwörtern. Ein System
hat einen oder mehrere **Zugänge**; was Maschinist darüber zeigen und tun kann, hängt von den Zugängen ab.

| Zugang | Liefert | Erlaubt |
|---|---|---|
| BMC (IPMI 2.0) | Temperaturen, Lüfter, Spannungen, Netzteile, Stromaufnahme, Ereignisprotokoll, Seriennummern | Ein, aus, Reset, Startgerät, Textkonsole, Einstellungen des BMC |
| BMC (grafische Konsole) | Bild des Servers, auch vor dem Start des Betriebssystems | Tastatur und Maus |
| SSH (Linux) | Auslastung von Prozessor und Arbeitsspeicher, Platten, Dienste, ausstehende Updates | Updates, Neustart, Dienste, Konfiguration |
| SNMP | Zustand von Geräten ohne SSH oder zusätzlich dazu (Synology, später Switches, USV) | – |
| Wake-on-LAN | – | Einschalten ohne BMC |
| Von aussen | Erreichbarkeit (Ping, Port, HTTP), Antwortzeit, Ablauf des Zertifikats | – |

Die Module rufen SSH nicht selbst auf, sondern sprechen mit dem Zugang über zwei Dinge: «Werte holen» und
«Aktion ausführen». Eine Aktion hat einen Namen und Parameter (`dienst_neu_starten`, `updates_einspielen`), kein
frei zusammengesetzter Befehl. So kann später ein Agent dieselben Aktionen ausführen, ohne dass sich die Module
ändern (Entscheid 2).

### Sicherheit

Maschinist hält die Schlüssel zu allen Servern. Darum gilt von der ersten Etappe an:

- **Zugangsdaten verschlüsselt.** Passwörter der BMC und der private SSH-Schlüssel liegen verschlüsselt in der
  Datenbank; der Schlüssel dazu steht in einer eigenen Datei, die nur der Dienst lesen kann. Das schützt eine
  kopierte Datenbank, nicht vor jemandem, der auf dem Server von Maschinist Root ist.
- **Protokoll.** Jeder Eingriff wird festgehalten: wer, wann, welches System, welche Aktion, mit welchem Ergebnis.
  Das Protokoll lässt sich in der Oberfläche nicht ändern.
- **Bestätigung.** Was einen Server anhält oder verändert (aus, Reset, Update, Neustart, geänderte Konfiguration),
  verlangt eine eigene Bestätigung mit dem Namen des Systems.
- **Rechte.** «Lesen» zeigt Werte und Protokolle. «Schreiben» löst festgelegte Aktionen aus. Die freie
  Befehlszeile und alles rund um Zugangsdaten bleiben den Administratoren (V3).
- **Fremde Schlüssel prüfen.** Beim Einrichten eines SSH-Zugangs zeigt Maschinist den Fingerabdruck des Servers;
  erst nach der Bestätigung wird er gemerkt. Ändert er sich später, verweigert Maschinist die Verbindung.
- **Eigener Benutzer je Zugang.** Am BMC ein eigener Benutzer für Maschinist (Rolle «Operator» genügt für Lesen
  und Schalten). Auf den Servern ein eigener Benutzer mit einer festen Liste erlaubter Befehle (Entscheid 13); welche
  Dienste, Dateien und Aktionen Maschinist dort anfassen darf, bestimmt der Server in seinen Listen (Entscheide 19, 20).
- **Nicht ins Internet.** Maschinist gehört ins interne Netz, die BMC in ein eigenes Verwaltungsnetz. IPMI 2.0
  verschlüsselt die Sitzung, hat aber bekannte Schwächen, die sich nicht wegkonfigurieren lassen.

### Modul 1: IPMI

**Stand (E2).** Gebaut ist das Lesen: Jede Minute fragt Maschinist jeden BMC ab – Stromzustand, Sensoren mit
Grenzwerten, Zustand der Netzteile, Stromaufnahme; alle zehn Minuten das Ereignisprotokoll, alle sechs Stunden Typ,
Seriennummern und Firmware. Je System läuft höchstens eine Abfrage zugleich, neben dem Zeitgeber her. Antwortet ein
BMC nicht, bleibt sein letzter Stand stehen und ist als solcher bezeichnet. Der Gesamtzustand eines Systems folgt
den Grenzwerten, die der BMC selbst führt (Warnung, kritisch), dem Gehäuse (Lüfter- oder Stromfehler) und dem Text
zum Zustand der Netzteile. Die Leser sind nach dem Aufbau der Ausgaben von ipmitool gebaut und gegen ein
nachgestelltes ipmitool mit erfundenen Werten geprüft. **Am echten Gerät** läuft das Lesen seit dem 12. Dezember
2026 an einer Supermicro-Platine der Baureihe X12, von einem Raspberry Pi aus: 33 Sensoren, alle sieben Abfragen
zusammen in anderthalb Sekunden, die Rolle «Operator» genügt. Drei Dinge waren dort anders als angenommen und sind
angepasst: ipmitool 1.8.19 schreibt das Jahr der Ereignisse zweistellig; die Platine führt nur die Grenzen
«kritisch» und «nicht behebbar», keine für «Warnung» – Maschinist zeigt die Grenzen jetzt so, wie das Gerät sie
führt; und die Stromaufnahme verweigert der BMC der Rolle «Operator»; der Rolle «Administrator» antwortet er mit 0 Watt
und dem Vermerk «deactivated» – das Netzteil dieses Geräts misst nicht. Maschinist zeigt in beiden Fällen keinen
Wert, sondern den Grund. Kommt gar keine Sitzung zustande, sagt ipmitool nur «Unable to establish»; Maschinist fragt darum einmal
ausführlich nach und nennt die Ursache: Passwort abgelehnt, Benutzer unbekannt, Rolle zu hoch, keine gemeinsame
Verschlüsselung – oder unter der Adresse antwortet kein BMC.

**Redfish (Entscheid 8).** Je Zugang ist der Weg zum BMC wählbar: IPMI oder Redfish, mit demselben Benutzer und
Passwort. Über Redfish liest Maschinist je Runde vier Seiten des BMC (System, Gehäuse, Temperaturen und Lüfter,
Spannungen und Netzteile) über eine HTTPS-Verbindung; an den zwei geprüften Geräten dauert das eine halbe Sekunde.
Der Stand hat dieselbe Form wie bei IPMI, die Messwerte laufen beim Wechsel des Wegs weiter, das Ereignisprotokoll
wird neu gelesen. Für den Gesamtzustand zählt zusätzlich das Urteil des BMC über System und Gehäuse – er sieht mehr
als die Sensoren, etwa ein geöffnetes Gehäuse. Das Zertifikat eines BMC ist selbst ausgestellt und lässt sich nicht
gegen eine Stelle prüfen: Maschinist merkt sich beim ersten Mal seinen Fingerabdruck und sendet das Passwort
später nur einem Gerät, das dasselbe Zertifikat zeigt; den Zugang neu zu speichern heisst, das Zertifikat neu zu
merken. Nach einer abgelehnten Anmeldung – auf beiden Wegen – versucht Maschinist es von selbst erst nach einer
Viertelstunde wieder, weil ein BMC ein Konto nach wenigen Fehlversuchen sperrt. Was noch offen
ist, steht in Frage 14.

**Was IPMI liefert – und was nicht.** Der BMC misst die Hardware: Temperaturen, Lüfterdrehzahlen, Spannungen,
Zustand der Netzteile, je nach Platine die Stromaufnahme. Er führt ein Ereignisprotokoll (Speicherfehler,
ausgefallenes Netzteil, Überhitzung) und kennt Typ und Seriennummern. Er weiss **nicht**, wie stark Prozessor,
Arbeitsspeicher und Platten ausgelastet sind – das weiss nur das Betriebssystem. Die Seite eines Servers zeigt
darum beides zusammen: Hardware vom BMC, Auslastung über SSH (Modul 2). Fehlt einer der Zugänge, fehlt dieser Teil.

**Kennzahlen.** Je Server: Zustand (in Ordnung, Warnung, kritisch), ein oder aus, Temperaturen, Lüfter, Netzteile,
Stromaufnahme, die letzten Ereignisse; jeder Wert mit Verlauf. Die Grenzwerte liefert der BMC mit.

**Schalten (E3, Teil 1 gebaut).** Wer am Modul das Recht «schreiben» hat, schaltet den Server von der Seite des
Systems aus. Jeder Befehl geht über eine eigene Seite, die sagt, was er bewirkt; was den Server anhält
(herunterfahren, aus, Reset, aus und wieder ein), verlangt dort den eingetippten Namen des Systems. Jeder Befehl
steht im Protokoll – auch der, den der BMC nicht annimmt, mit dessen Grund. Angeboten wird nur, was der BMC auf
dem gewählten Weg kann: Über Redfish fehlt bei den geprüften Geräten «aus und wieder ein». Über Redfish lässt
sich zusätzlich der Gehäusekontakt zurücksetzen.

**Einstellen (E3).** Auf derselben Seite steht, wie der BMC eingestellt ist: die Betriebsart der Lüfter (eine Eigenheit
von Supermicro; angeboten nur dort), das Verhalten nach einem Stromausfall (nur über IPMI), das Netzwerk des BMC
(nur zur Ansicht) und – über Redfish – ob «SMC RAKP» eingeschaltet ist. Wer schreiben darf, ändert Lüfter und
Stromverhalten und leert das Ereignisprotokoll des Geräts; jede Änderung steht im Protokoll. Die Einstellungen
liest Maschinist alle sechs Stunden, nach jeder Änderung und auf «Jetzt abfragen».
 Ein Befehl geht nie zweimal hinaus, auch wenn die Verbindung
abbricht. **An echten Geräten ist das Schalten noch nicht geprüft** (offene Frage 4).

Einschalten, sanft herunterfahren (wie ein Druck auf den Knopf), hart ausschalten, Reset, aus und
wieder ein. Startgerät für den nächsten Start wählen (Platte, Netzwerk, BIOS-Einstellungen). Die Lampe zum
Auffinden im Schrank ein- und ausschalten.

**Textkonsole.** IPMI 2.0 kennt die **Textkonsole über das Netz** (Serial over LAN). Maschinist zeigt sie im
Browser. Damit man dort etwas sieht, muss der Server seine Ausgabe auf die serielle Schnittstelle legen: im BIOS
(«Console Redirection») und im Betriebssystem (Startmeldungen und Anmeldung auf der seriellen Konsole).
Maschinist zeigt je Server, was dafür einzustellen ist. Die Textkonsole ist der sichere Weg: Sie ist Standard und
zeigt bei Supermicro auch das BIOS.

**Gebaut (E5, Entscheid 10).**

- *Eine Sitzung je System*, mehr lässt auch der BMC nicht zu. Sie gehört niemandem allein: Alle mit dem Recht
  «schreiben» am Modul IPMI sehen dieselbe Konsole und können tippen. Auch das Zusehen verlangt dieses Recht, weil
  auf einer Konsole eine angemeldete Sitzung offen stehen kann.
- *Die Sitzung läuft in Maschinist, nicht im Browser.* Wer die Seite schliesst und wieder öffnet, sieht die letzte
  Ausgabe (bis 256 KiB) und ist wieder dabei. Sieht zehn Minuten niemand zu, trennt Maschinist die Konsole.
- *Immer über IPMI*, auch wenn der BMC sonst über Redfish gelesen wird – Redfish kennt keine Textkonsole. Es gelten
  Adresse, Benutzer und Passwort des Zugangs und der übliche Port 623. Ist am BMC «SMC RAKP» eingeschaltet,
  versucht Maschinist es gar nicht erst (jeder Versuch wäre eine abgelehnte Anmeldung) – sieht aber beim Verbinden
  über Redfish nach, ob es inzwischen ausgeschaltet ist.
- *Vor dem Öffnen* fragt Maschinist den BMC, wie seine Konsole eingestellt ist (eingeschaltet, Geschwindigkeit,
  verlangte Rolle). Scheitert die Anmeldung, nennt es die Ursache – mit genau einem Versuch.
- *Fluchtzeichen.* ipmitool trennt bei «~.» am Zeilenanfang. Weil das in vi ein gewöhnlicher Griff ist, bekommt
  ipmitool ein Steuerzeichen als Fluchtzeichen, das Maschinist aus der Eingabe nimmt.
- *Ende.* Beim Trennen gibt Maschinist die Konsole am BMC selbst frei; ipmitool kann das beim Beenden nicht. Hält
  der BMC die Konsole für belegt (etwa von seiner Weboberfläche her), gibt es «Fremde Sitzung trennen und verbinden».
- *Protokoll.* Öffnen und Trennen stehen im Protokoll, mit Namen. Was getippt wird, steht nirgends.
- *Anleitung* auf einer eigenen Seite: was im BIOS und in Linux einzustellen ist, mit den Angaben, die der BMC selbst nennt;
  dazu Knöpfe für Tasten, die der Browser für sich behält (Esc, Del, F2, F11, F12), in der Schreibweise für ein
  BIOS mit Terminalart VT-UTF8.
- *Absprung* zur Weboberfläche des BMC, auf der Seite des Servers und der Konsole.
- *Eigenes Fenster und Grösse:* Die Konsole öffnet sich in einem neuen Fenster, das nur sie zeigt – ohne Menü und
  Fusszeile von Maschinist, mit einer Leiste ihrer Befehle (verbinden, trennen, Grösse, Tasten). Die Anleitung hat
  eine eigene Seite, erreichbar über das Fragezeichen in der Leiste. Die Grösse folgt ab Werk dem
  Fenster (nie kleiner als 80 × 24); feste Grössen bleiben wählbar. Weil eine serielle Konsole die Grösse nicht von
  selbst erfährt, tippt ein Knopf sie der Shell als Befehl ein («stty rows … cols …»).

Nicht gebaut: «Break» senden, Mitschnitt der Konsole in eine Datei, Wahl des Zeichensatzes.

**Grafische Konsole** (Entscheid 5). Für Bild, Tastatur und Maus gibt es keinen einheitlichen Standard: IPMI
kennt nur Text, und Redfish sagt bloss, dass eine grafische Konsole vorhanden ist. Jeder Hersteller geht seinen
eigenen Weg. Maschinist baut darum je nach Platine einen von drei Wegen:

1. **Ältere Supermicro-Platinen** (etwa X9 bis X11, Konsole bisher über Java): Der BMC spricht eine abgewandelte
   Form von VNC (Hersteller ATEN, Port 5900) mit eigener Anmeldung und eigener Bildkodierung. Maschinist meldet
   sich am BMC an, übersetzt und zeigt das Bild im Browser – auch in Firefox. Die Kodierung hängt vom Baustein
   des BMC und vom Stand der Firmware ab; jede Platine ist einzeln zu prüfen.
2. **Neuere Platinen** mit eigener Konsole im Browser: Maschinist meldet sich selbst am BMC an und reicht dessen
   Konsole durch. Man bleibt in Maschinist und braucht die Oberfläche von Supermicro nicht.
3. **Unabhängig von der Platine:** ein Zusatzgerät je Server am Bildschirm- und USB-Anschluss, mit offener
   Software (PiKVM, JetKVM, NanoKVM). Maschinist bindet es ein. Das ist der Ausweg für eine Platine, bei der Weg 1
   und 2 nicht gehen; für die Synology gibt es ihn nicht (kein Bildschirmanschluss).

Im Browser zeichnet noVNC das Bild (freie Software unter MPL-2.0, als eigene Dateien mitgeliefert). Auf GitHub
gibt es kleine Projekte, die Weg 1 nachgebaut haben; sie sind jung und je nur an einzelnen Platinen geprüft,
taugen also als Vorlage für das Protokoll, nicht als fertiger Baustein. Das Einlegen einer ISO-Datei als
virtuelles Laufwerk gehört nicht zur ersten Fassung (offene Frage 13).

**Gebaut (E6, Stufe 1, Entscheid 11).** An den geprüften BMC (Baureihen X12 und X13) ist die Konsole des
Herstellers eine Seite im Browser auf der Grundlage von noVNC; in ihrem Code sind Chrome und Firefox ausdrücklich
vorgesehen. Der BMC nennt über Redfish (`Managers/…/Oem/Supermicro/IKVM`) eine Adresse dafür, die einen Schlüssel
für genau eine Sitzung trägt.

- *Ein Knopf* «Grafische Konsole» auf der Seite des Servers und der Textkonsole. Maschinist holt die Adresse beim
  BMC und schickt den Browser in einem neuen Fenster dorthin. Geöffnet wird nur auf einen Knopfdruck hin, nie durch
  den blossen Aufruf einer Adresse.
- *Nur an den BMC selbst:* Maschinist nimmt als Ziel nur eine Stelle auf dem BMC an, nie eine fremde Adresse.
- *Immer über Redfish*, auch wenn beim Zugang IPMI gewählt ist – dann mit demselben Benutzer am üblichen Port von
  HTTPS; das Zertifikat wird wie beim Lesen beim ersten Mal gemerkt.
- *Protokoll:* Wer die Konsole öffnet, steht im Protokoll; der Schlüssel nie.
- *Grenzen:* Bild, Tastatur und Maus laufen zwischen Browser und BMC, nicht über Maschinist. Der Browser muss den
  BMC also selbst erreichen und dessen Zertifikat annehmen, und Maschinist sieht nicht, wann die Sitzung endet.

Nicht gebaut: Weg 1 (ältere Platinen mit Java-Konsole) – keine solche Platine ist im Bestand; das Durchreichen
durch Maschinist; ein eigener Betrachter; das Einlegen einer ISO-Datei.

Die grafische Konsole ist ein Eingriff wie die Textkonsole: Sie verlangt das Recht «schreiben», und jede Sitzung
steht im Protokoll. Der Absprung in die Weboberfläche des BMC bleibt daneben bestehen.

**Einstellen.** Lesen und ändern, was IPMI einheitlich anbietet: Netzwerk des BMC, Verhalten nach einem
Stromausfall (aus bleiben, einschalten, wie vorher), Grenzwerte der Sensoren, Ereignisprotokoll leeren, der
Watchdog des BMC (setzt den Server zurück, wenn das Betriebssystem sich nicht mehr meldet). Dazu, als Eigenheit
von Supermicro, die Betriebsart der Lüfter. BIOS-Einstellungen und Firmware gehen über IPMI nicht; neuere
Supermicro-Platinen bieten dafür Redfish an, teils nur mit Lizenz (offene Frage 3).

**Synology DS1823xs+.** Kein BMC. Gelesen wird sie über SNMP Version 3 (Entscheid 17), als Zugang der Art «SNMP»:

- *Was gelesen wird:* Zustand von System, Netzteil und Lüftern, Temperatur, Modell und Fassung von DSM; je Platte
  Zustand, Gesundheit, Temperatur, fehlerhafte Sektoren; je Speicherpool Zustand und Grösse; die Belegung der
  Volumes; Last, Prozessor und Arbeitsspeicher; die Netzwerkkarten mit ihren Hardware-Adressen. Eine Runde sind
  sieben Abfragen, jede Minute; die Netzwerkkarten einmal in der Stunde.
- *Urteil:* Maschinist urteilt nicht selbst über Platten und Pools, es übernimmt das Urteil des Geräts. Kritisch:
  System oder Netzteil gestört, Pool beeinträchtigt oder abgestürzt, Platte abgestürzt oder «kritisch», Volume ab
  97 %. Auffällig: Lüfter gestört, Pool in Reparatur, Platte mit Warnung, Volume ab 90 %.
- *Störungen:* vier Regeln im Watchdog – antwortet nicht, lehnt die Anmeldung ab, kritischer Zustand,
  Auffälligkeit – mit Meldung über die eingerichteten Kanäle. Nach einer abgelehnten Anmeldung wartet Maschinist
  eine Viertelstunde, bevor es von selbst wieder anklopft.
- *Ursachen:* Maschinist unterscheidet, ob niemand antwortet, das Passwort abgelehnt wird, der Benutzer unbekannt
  ist oder das Passwort der Verschlüsselung nicht stimmt (dann antwortet das Gerät auf die Anmeldung, danach nicht
  mehr).
- *Updates von DSM:* werden nur gemeldet («Update verfügbar»), nicht angestossen.
- *Einschalten:* über Wake-on-LAN an die Hardware-Adressen, die das Gerät selbst genannt hat (oder eine beim Zugang
  eingetragene). Das Paket geht als Rundruf ins Netz von Maschinist; es gibt keine Antwort – ob es geklappt hat,
  zeigt die nächste Abfrage.
- *Andere Geräte:* Ein Gerät, das die Nummern von Synology nicht kennt, wird mit dem gelesen, was jeder SNMP-Dienst
  nennt (Name, Laufzeit, Last, Arbeitsspeicher, Dateisysteme, Netzwerkkarten).
- *Nicht gebaut:* Herunterfahren und Neustart. Dafür bräuchte Maschinist an der Synology ein Konto mit
  Administratorrechten (über die Schnittstelle von DSM oder SSH) – das ist so entschieden (Entscheid 21). Eine Konsole vor dem Start gibt es
  bei diesem Gerät nicht.

### Modul 2: Systeme

**Zugang einrichten.** Maschinist erzeugt ein eigenes Schlüsselpaar. Zum Einrichten zeigt es einen Befehl für den
Zielserver: Er legt den Benutzer an, hinterlegt den öffentlichen Schlüssel und die Liste der erlaubten Befehle.

**Gebaut (E7, Entscheide 13 und 14).**

- *Schlüsselpaar:* eines für ganz Maschinist (Ed25519), beim ersten Mal erzeugt. Der private Schlüssel liegt
  verschlüsselt in der Datenbank und geht mit ihr in die Sicherung.
- *Einrichten in drei Schritten,* beim Zugang des Systems: (1) Befehle für den Server – Benutzer anlegen, das
  Programm `maschinist-lesen` von Maschinist holen, den Schlüssel so hinterlegen, dass er nur dieses Programm starten
  kann, ohne Weiterleitungen und ohne Terminal; (2) den Schlüssel des Servers abrufen, den Fingerabdruck vergleichen
  und bestätigen; (3) die Verbindung prüfen.
- *Der Server legt fest, was Maschinist darf.* `maschinist-lesen` nimmt nur die Aufträge «lesen» und «updates» an,
  liest nur und ändert nichts. Alles andere weist es ab.
- *Schlüssel des Servers:* Ohne bestätigten Schlüssel verbindet sich Maschinist nicht. Zeigt der Server später einen
  anderen, kommt keine Verbindung zustande; nach einer geänderten Adresse oder einem geänderten Port ist neu zu
  bestätigen.
- *Lesen jede Minute:* Betriebssystem und Kernel, Rechnername, Laufzeit, Last, Prozessor, Arbeitsspeicher,
  Auslagerung, Platten, fehlgeschlagene Dienste, ob ein Neustart nötig ist. Alle sechs Stunden und auf «Jetzt
  abfragen»: ausstehende Updates mit Herkunft, Sicherheitsupdates hervorgehoben (zuerst `apt`).
- *Verlauf:* Last, Prozessor, Arbeitsspeicher, Auslagerung und jede Platte, mit Grafik. Die Belegung der Platten kommt
  nur alle fünf Minuten in den Verlauf – sie ändert sich langsam, und ein Proxmox-Server nennt zwei Dutzend davon.
- *ZFS:* Wie voll ein Pool ist, zeigt `df` nicht. Das Skript meldet darum die Pools selbst (`zpool list`), neben den
  Dateisystemen darin. Was keine Platte ist (etwa die Verwaltung von Proxmox unter /etc/pve), lässt es weg.
  In der Anzeige stehen die Dateisysteme in den Pools – bei Proxmox je Container eines – eingeklappt; eines, das
  selbst ab 90 Prozent belegt ist, bleibt immer zu sehen.
- *Fassung des Skripts:* Es nennt seine Fassung. Liegt auf einem Server eine ältere, als Maschinist mitbringt, geht
  es weiter wie bisher – mit einem Hinweis und dem Befehl zum Erneuern.
- *Auffälligkeiten:* Platte ab 90 Prozent belegt (ab 97 kritisch), fehlgeschlagene Dienste – und, wenn eingestellt,
  Arbeitsspeicher oder Last über ihrer Schwelle. Die Schwellen sind einstellbar; daraus werden Störungen und
  Meldungen (E10, siehe «Benachrichtigungen»).
- *Wenn es nicht geht,* nennt Maschinist die Ursache: Schlüssel abgelehnt, anderer Schlüssel des Servers, keine
  Verbindung, falsches Programm auf dem Server. Nach einer Ablehnung wartet es eine Viertelstunde, bevor es von
  selbst wieder anklopft.

Nicht gebaut: das SSH-Terminal (entfällt mit Entscheid 13), andere Paketverwalter als `apt`, Netzwerk und
Temperaturen des Betriebssystems.

**Kennzahlen.** Jede Minute: Last, Prozessor, Arbeitsspeicher, Auslagerung, Platten (belegt, frei), Laufzeit,
Betriebssystem und Kernel, fehlgeschlagene Dienste, ausstehende Updates (davon Sicherheitsupdates), ob ein
Neustart nötig ist.

**Updates für Linux.** Zuerst `apt` (Debian, Ubuntu, Raspberry Pi OS, Proxmox), der Aufbau lässt weitere
Paketverwalter zu (`dnf`, `zypper`).

**Gebaut (E8, Teil 1, Entscheid 15):** an einem einzelnen Server die Paketlisten neu laden, alle Updates oder nur
Sicherheitsupdates einspielen, neu starten.

- *Freigabe:* beim Zugang als vierter Schritt – sudo einrichten, falls es fehlt, beide Programme holen, die Prüfsumme
  von `maschinist-pflegen` vergleichen, die sudo-Regel anlegen. Zurücknehmen: die Regel löschen.
- *Bestätigung:* Einspielen und Neustart verlangen den eingetippten Namen des Systems und das Recht «schreiben» am
  Modul Systeme. Jeder Eingriff steht im Protokoll.
- *Lauf:* Ein Server spielt nie zweimal zugleich ein; wer es noch einmal verlangt, sieht den laufenden Lauf. Der Lauf
  lädt zuerst die Paketlisten und spielt dann ein, ohne Rückfragen; eigene Konfigurationsdateien bleiben. Unter
  Proxmox läuft `dist-upgrade`, sonst `upgrade` mit neuen, aber ohne entfernte Pakete. Dienste, die nach dem Update
  neu zu starten wären, werden nur genannt.
- *Zurückgehaltene Pakete:* Was apt zurückhielte, weil dafür andere Pakete entfernt oder ersetzt werden müssten,
  rechnet der Server beim Lesen durch (ohne etwas zu ändern); Maschinist kennzeichnet diese Pakete. «Alle Updates
  einspielen» lässt sie liegen. Dafür gibt es einen dritten Lauf, **«vollständig»** (`dist-upgrade`), der nur
  angeboten wird, wenn es etwas Zurückgehaltenes gibt – mit dem Hinweis, dass apt dabei Pakete entfernen darf.
- *Fassungen:* Beide Programme nennen ihre Fassung; liegt auf einem Server eine ältere, zeigt Maschinist einen
  Hinweis und, was damit noch nicht geht.
- *Aufräumen:* Nach jedem gelungenen Einspielen entfernt der Lauf Pakete, die als Abhängigkeit kamen und die niemand
  mehr braucht (`autoremove`, etwa alte Kernel), und löscht veraltete Paketdateien (`autoclean`) – Entscheid 16. Was
  wegfiele, rechnet der Server beim Lesen durch; Maschinist zeigt die Zahl und bietet «Aufräumen» als eigenen Lauf an.
- *Pakete sperren:* Ein Paket lässt sich je Server sperren (`apt-mark hold`) und wieder freigeben. Ein gesperrtes
  Paket spielt kein Lauf ein, auch der vollständige nicht; in der Liste der Updates ist es gekennzeichnet und zählt
  bei den Knöpfen nicht mit. «Gesperrt» ist etwas anderes als «zurückgehalten»: Das erste will der Administrator,
  das zweite tut apt von sich aus.
- *Update-Pläne:* Ein Plan nennt Server in einer festen Reihenfolge und was eingespielt wird (alle, nur Sicherheit,
  vollständig). Er läuft auf Knopfdruck – mit eingetipptem Namen – oder nach Zeitplan: Wochentage, eine Uhrzeit (die
  des Rechners, auf dem Maschinist läuft) und ein Wartungsfenster. Je Server läuft derselbe Auftrag wie von Hand, mit
  eigener Ausgabe. Scheitert ein Server, hält der Plan an (oder macht weiter, wenn er so eingestellt ist). Nach dem
  Ende des Fensters beginnt er keinen weiteren Server; ein laufendes Update läuft zu Ende. Ein Plan läuft nie zweimal
  zugleich und je Fenster einmal; wird er mitten in seinem Fenster gespeichert, beginnt er erst beim nächsten.
- *Neustart im Plan:* nur, wenn der Plan es erlaubt und der Server es nach dem Update verlangt. Der Plan wartet dann
  bis zu einer Viertelstunde, bis der Server wieder antwortet, bevor der nächste drankommt; solange gilt der Server
  als in Wartung (20 Minuten), damit keine Störungsmeldungen hinausgehen.
- *Ergebnis melden:* je Plan nie, nur bei einem Fehler oder immer – über die eingerichteten Kanäle, auch in der
  Ruhezeit; ein gelungener Lauf mit niedriger Dringlichkeit. Diese Meldung wird nicht wiederholt, wenn sie scheitert.
- *Ausgabe:* Maschinist fragt alle drei Sekunden nach; die Ausgabe von apt läuft im Browser mit und bleibt im Auftrag
  stehen. Bleibt der Server stumm (etwa weil er SSH erneuert), wartet Maschinist bis zu einer Viertelstunde.
- *Neustart:* nie von selbst, nur auf Knopfdruck – oder in einem Plan, der es ausdrücklich erlaubt; der Server lehnt
  ihn ab, solange ein Lauf im Gang ist.

Nicht gebaut (Teil 2): mehrere Server oder eine Gruppe in festgelegter Reihenfolge, Zeitplan und Wartungsfenster,
Pakete zurückhalten, andere Paketverwalter als `apt`.

Der Plan im Ganzen:

- Anzeigen, was ansteht; Paketlisten neu laden.
- Einspielen: alles oder nur Sicherheitsupdates; ein Server, eine Gruppe oder alle, in festgelegter Reihenfolge.
- Der Lauf wird auf dem Zielserver als eigener Auftrag gestartet und läuft zu Ende, auch wenn die Verbindung
  abbricht – wichtig, wenn das Update SSH selbst trifft oder den Server, auf dem Maschinist läuft.
- Die Ausgabe läuft im Browser mit und bleibt im Protokoll. Rückfragen der Pakete werden nach fester Regel
  beantwortet (eigene Konfigurationsdateien bleiben).
- Neustart nötig: anzeigen, auf Wunsch gleich oder im Wartungsfenster neu starten.
- Zeitplan: Updates je Gruppe in einem Wartungsfenster, mit Meldung vorher und nachher. Pakete zurückhalten.

**Windows.** Entfällt (Entscheid 22). Vorgesehen war der Weg über den SSH-Dienst, den Windows mitbringt, und
PowerShell; das Einspielen von Updates hätte dort eine geplante Aufgabe verlangt.

**Watchdog.** Regeln je System oder Gruppe: nicht erreichbar, Platte voll, Last oder Arbeitsspeicher über einer
Schwelle, Temperatur, Lüfter steht, Netzteil ausgefallen, neues kritisches Ereignis am BMC, Dienst
fehlgeschlagen, Updates seit N Tagen offen, Neustart steht aus. Eine Regel schlägt erst an, wenn der Zustand
mehrere Messungen anhält. Folgen: melden – und, wenn eingeschaltet (V4), eingreifen: Dienst neu starten, Server
über SSH neu starten, oder über IPMI zurücksetzen, wenn er eine festgelegte Zeit nicht antwortet. Jeder
automatische Eingriff hat eine Obergrenze (höchstens einmal je Stunde) und ruht im Wartungsfenster.

### Modul 3: Anwendungen

Eine **Anwendung** läuft auf einem System und folgt einer **Vorlage**.

**Gebaut (E11, Teil 1; Entscheid 19).** Eine Anwendung gehört zu einem System und hat bis zu zwei Prüfungen, jede
Minute:

- *Dienst:* Zustand bei systemd (läuft, seit wann, Arbeitsspeicher, Rechenzeit, Neustarts), gelesen über SSH – alle
  Dienste eines Systems in einem Aufruf.
- *Adresse:* Maschinist ruft sie selbst auf und prüft Status (200 bis 399), einen erwarteten Text, die Antwortzeit
  und wie lange das Zertifikat noch gilt. Einer Weiterleitung folgt es nicht.
- *Störungen:* Dienst läuft nicht, Adresse antwortet nicht richtig, Zertifikat läuft in weniger als 14 Tagen ab –
  je Anwendung eine Störung, mit Meldung. Antwortet der Server gar nicht, meldet das die Regel für den Server.
- *Schalten:* starten, stoppen, neu starten, neu laden – nur bei Diensten, die der Server freigibt (Entscheid 19);
  stoppen und neu starten verlangen den eingetippten Namen der Anwendung.
- *Protokoll:* die letzten 200 Zeilen aus dem Journal, für dieselben Dienste; das Lesen steht im Protokoll von
  Maschinist.
- *Rechte:* Anlegen und ändern dürfen nur Administratoren (eine Adresse ist etwas, das Maschinist aufruft); schalten
  und das Protokoll lesen verlangt Schreibrecht am Modul.

**Gebaut (E12; Entscheid 24).** Vorlagen für Anwendungen, nur für Administratoren:

- *Anlegen:* von Hand, als Kopie einer anderen Vorlage oder aus einer eingerichteten Anwendung («Als Vorlage
  speichern»; steht in ihrer Adresse die Adresse des Systems, wird daraus der Platzhalter `{adresse}`).
- *Parameter:* bis zu zwölf je Vorlage, je mit Schlüssel, Bezeichnung, Vorgabe und Hinweis.
- *Anwenden:* System wählen, Parameter ausfüllen – daraus entsteht eine Anwendung, die gleich geprüft wird. Die Seite
  zeigt vorher, was die Vorlage anlegt.
- *Als Datei:* aus- und einlesen als JSON (höchstens 64 KiB, mit Kennung der Fassung); eine eingelesene Vorlage wird
  geprüft wie eine von Hand angelegte.
- *Mitgeliefert:* beliebiger systemd-Dienst, Webdienst mit Prüfadresse, nginx, Apache, PostgreSQL, MariaDB, Docker – in
  vier Sprachen.

**Gebaut (E11, Teil 2; Entscheid 20).** Konfigurationsdateien und eigene Aktionen, nur für Administratoren und nur,
soweit der Server sie freigibt. Sein Administrator führt dafür zwei Listen, die root gehören:

- `/etc/maschinist/dateien` – je Zeile der ganze Pfad einer Datei, die Maschinist lesen und schreiben darf;
- `/etc/maschinist/aktionen` – je Zeile der Name einer Aktion und dahinter der Befehl. Maschinist nennt nur den Namen;
  den Befehl kann es weder wählen noch ändern. Er läuft als root, höchstens 110 Sekunden.

Eine Liste, die nicht root gehört oder die andere ändern können, zählt nicht. Was Maschinist damit tut:

- *Freigaben lesen:* jede Minute, was der Server freigegeben hat – samt dem Befehl jeder Aktion, damit zu sehen ist,
  was ein Knopf auslöst. Was eine Anwendung nennt, der Server aber nicht kennt, trägt «nicht freigegeben»; die Seite
  zeigt die Zeilen, mit denen der Administrator des Servers es freigibt.
- *Datei lesen:* gewöhnliche Textdateien bis 256 KiB; kein Verweis, auch nicht auf dem Weg dorthin. Das Lesen steht im
  Protokoll – eine Konfigurationsdatei kann Passwörter enthalten.
- *Datei schreiben:* in zwei Schritten – zuerst der Vergleich mit der Fassung auf dem Server, dann das Schreiben.
  Geschrieben wird nur, wenn die Datei dort noch so ist, wie sie gelesen wurde (Prüfsumme); Besitzer und Rechte
  bleiben, die neue Fassung ersetzt die alte in einem Zug. Der Inhalt reist über die Standardeingabe, nie über die
  Befehlszeile.
- *Fassungen:* Maschinist behält die letzten 30 Fassungen je Datei – vorgefundene, geschriebene, zurückgespielte –,
  verschlüsselt mit dem Schlüssel des Tresors. Jede lässt sich ins Feld holen und nach dem Vergleich zurückschreiben.
- *Rückweg:* Auf Wunsch startet Maschinist nach dem Schreiben den Dienst neu. Kommt er nicht hoch, spielt es die
  bisherige Fassung zurück und startet ihn noch einmal.
- *Aktionen:* Vor dem Auslösen zeigt die Seite den Befehl, wie der Server ihn zuletzt genannt hat; danach Rückgabe und
  Ausgabe. Jede Aktion steht im Protokoll.
- *Vorlagen* nehmen die Dateien (auch mit Platzhaltern) und die Namen der Aktionen auf; ihre Datei trägt dann die
  Fassung 2.

**Gebaut (0.21.0; Entscheid 26).** Updates von Anwendungen:

- *Aktion als eigener Lauf:* Kann der Server es (`maschinist-pflegen` 7, `maschinist-lesen` 10), startet jede Aktion dort
  als Dienst von systemd. Sie darf bis zu zwei Stunden dauern und läuft zu Ende, auch wenn die Verbindung abbricht;
  Maschinist verfolgt sie als Auftrag, die Ausgabe läuft im Browser mit. Dieselbe Aktion läuft nie zweimal zugleich;
  solange eine läuft, startet der Server nicht neu. Mit älteren Programmen läuft sie wie bisher, höchstens 110 Sekunden.
- *Rollen:* Eine Anwendung nennt die Aktion, die sie aktualisiert, und die, die prüft, ob ein Update bereitsteht.
- *Prüfung:* einmal am Tag (nach einem Fehlschlag nach sechs Stunden) und auf Knopfdruck. Rückgabe 0 heisst «aktuell»,
  10 «ein Update steht bereit», alles andere «Prüfung gescheitert». Das Ergebnis steht bei der Anwendung und in der
  Übersicht; nach einem gelungenen Update prüft Maschinist gleich noch einmal.
- *Im Update-Plan:* Mit dem Haken «Anwendungen aktualisieren» nimmt der Plan je Server nach Betriebssystem und Neustart
  die Update-Aktionen seiner Anwendungen, der Reihe nach, und wartet bis zu fünf Minuten, bis Dienst und Adresse wieder
  in Ordnung sind. Erst dann kommt der nächste Server; scheitert etwas, gilt die Regel des Plans (anhalten oder
  weitermachen). Solange gilt der Server als in Wartung, danach wieder, wie es vorher stand.

Nicht gebaut: einzelne Werte einer Datei als Formular, ein Prüfbefehl vor dem Neustart, verdeckte geheime Werte in der
Anzeige (wer eine Datei ansehen darf, sieht sie ganz).

**Überwachen.** Läuft der Dienst (systemd)? Antwortet die Adresse (HTTP: Status, erwarteter Text, Antwortzeit,
Zertifikat)? Ist der Port offen? Dazu Fassung, Speicher- und Prozessorverbrauch des Dienstes, die letzten Zeilen
des Protokolls.

**Eingreifen.** Starten, stoppen, neu starten, neu laden; dazu eigene Aktionen der Vorlage («Update einspielen»,
«Zwischenspeicher leeren»).

**Konfigurieren.** Die Vorlage nennt die Konfigurationsdateien. Jede lässt sich als Text bearbeiten; für Dateien
aus Name-Wert-Zeilen (Umgebungsdateien) kann die Vorlage einzelne **Parameter** beschreiben – Name, Art,
erlaubte Werte, Erklärung –, die dann als Formular erscheinen. Vor dem Speichern zeigt Maschinist den
Unterschied, behält die alte Fassung, prüft auf Wunsch mit einem Befehl der Anwendung und startet den Dienst neu.
Kommt er nicht hoch, wird die alte Fassung zurückgespielt. Geheime Werte bleiben verdeckt.

**Vorlagen.** Eine Vorlage beschreibt: Dienste, Prüfungen, Konfigurationsdateien mit Parametern, Aktionen,
Protokollquellen. Sie lässt sich aus einer eingerichteten Anwendung speichern, auf andere Systeme anwenden und
als Datei (JSON) aus- und einlesen. Mitgeliefert werden allgemeine Vorlagen (beliebiger systemd-Dienst,
Webserver, Datenbank); Vorlagen für eigene Anwendungen legt man selbst an. Nur Administratoren dürfen Vorlagen
anlegen, ändern, einlesen und anwenden. Befehle enthält eine Vorlage nicht (Entscheid 24) – der ursprüngliche Plan,
vor der ersten Anwendung alle Befehle zu zeigen, entfällt damit.

### Benachrichtigungen

Störung und Entwarnung gehen an einen oder mehrere Kanäle: E-Mail, dazu ein Dienst fürs Handy (ntfy, Gotify,
Telegram) und ein frei wählbarer Webhook, mit Ruhezeiten und Wiederholung, solange die Störung anhält.

**Gebaut (E4, Entscheid 9): E-Mail und Gotify.**

- *Regeln.* Sieben Regeln: Der BMC antwortet nicht, lehnt die Anmeldung ab, der Zustand ist kritisch oder eine
  Warnung, der Server ist ausgeschaltet (ab Werk aus), kein Ping, ein Port ist zu. Je Regel einstellbar: ein oder
  aus, nach wie vielen Messungen in Folge sie anschlägt, wie schwer sie wiegt. Eine einzelne verlorene Antwort ist
  damit keine Störung; beendet ist eine Störung nach zwei guten Messungen in Folge.
- *Erreichbarkeit.* Je System wählbar: Ping und bis zu acht TCP-Ports an der Adresse des Systems, jede Minute.
- *Kanäle.* Beliebig viele, je Kanal ein oder aus und «nur Kritisches». Passwort des Mailservers und Schlüssel bei
  Gotify liegen im Tresor. Eine Probe-Meldung zeigt, ob der Kanal geht, und nennt sonst den Grund in den Worten des
  Dienstes.
- *Ausgang.* Eine Meldung wird nicht sofort gesendet, sondern in den Ausgang gelegt. Scheitert das Senden, wird es
  nach 1, 5, 15, 60 und 180 Minuten wieder versucht und dann aufgegeben; was wartet, steht auf der Seite.
- *Ruhezeit.* In der Ruhezeit gehen nur kritische Meldungen hinaus. Warnungen aus dieser Zeit werden nicht
  nachgereicht; sie stehen unter «Störungen».
- *Wartung.* Je System «in Wartung bis»: Störungen entstehen weiter und sind zu sehen, aber es geht keine Meldung
  hinaus – auch nicht, wenn sie nach der Wartung enden.
- *Wiederholung.* Kritische Störungen, die andauern, werden nach einer einstellbaren Zahl Stunden wieder gemeldet.

Nicht gebaut: Kanäle je Regel oder je Gruppe von Systemen wählen (heute gilt jeder Kanal für alles oder nur für
Kritisches), Regeln auf einzelne Messwerte mit eigenen Schwellen (heute zählt das Urteil des BMC und seiner
Grenzwerte), ntfy, Telegram und Webhook.

**Regeln für Linux-Server (E10, Teil 1).** Sechs Regeln: Der Server antwortet nicht über SSH, lehnt den Schlüssel
ab, ist in kritischem Zustand oder auffällig, verlangt einen Neustart, Sicherheitsupdates stehen aus – die letzten
beiden ab Werk aus. Ein Server, dessen Schlüssel noch nicht bestätigt ist, ist keine Störung. Eine ausgeschaltete
Regel beendet ihre offene Störung, auch wenn der Zustand anhält.

**Dienste neu starten (E10, Teil 2).** Bei einem fehlgeschlagenen Dienst steht auf der Seite des Servers ein Knopf
«Neu starten» (Schreibrecht am Modul Systeme). Je System lässt sich einschalten, dass Maschinist das von selbst tut
(Entscheid 18): nach einer Abfrage nach der Uhr, je Dienst höchstens einmal in der Stunde und dreimal in 24 Stunden,
höchstens drei Dienste je Runde, nie während einer Wartung. Jeder Versuch steht im Protokoll und geht – gelungen mit
niedriger, gescheitert mit hoher Dringlichkeit – an die Kanäle. Auf dem Server prüft `maschinist-pflegen` selbst, dass
der Dienst fehlgeschlagen ist; einen laufenden Dienst startet es nicht neu.

**Schwellen.** Einstellbar unter «Meldungen»: Platte auffällig und kritisch ab (Vorgabe 90 und 97 Prozent; gilt
auch für ZFS-Pools und die Volumes einer Synology), Arbeitsspeicher auffällig ab, Last je Prozessor über fünf
Minuten auffällig ab. Die letzten beiden sind ab Werk aus, weil sie von Server zu Server Verschiedenes bedeuten.

**Wer überwacht den Maschinisten?** Fällt Maschinist selbst aus, meldet niemand etwas. Zwei Vorkehrungen: systemd
startet den Dienst neu, wenn er sich nicht mehr meldet; und das **Lebenszeichen** – Maschinist ruft in einem
einstellbaren Abstand eine fremde Adresse auf, die Alarm schlägt, wenn der Aufruf ausbleibt (etwa ein «Push»-Monitor
in Uptime Kuma). Gesendet wird nichts als der Aufruf selbst.

### Messwerte und Verlauf

Messwerte liegen in der Datenbank und werden mit dem Alter verdichtet: jede Messung für zwei Tage, Mittel über
fünf Minuten für einen Monat, Mittel über eine Stunde für zwei Jahre (einstellbar). So bleibt die Datei auch auf
einem Raspberry Pi klein. Die Grafiken zeichnet der Server.

### Sicherung und Wiederherstellung

Wie in Fünfliber: Borg, täglich und auf Knopfdruck, Wiederherstellung aus der Oberfläche und über einen
Notfall-Befehl. Gesichert werden Datenbank, Schlüsseldatei und Einstellungen. Die Sicherung enthält damit die
Schlüssel zu allen Servern – das Borg-Archiv muss verschlüsselt sein; Maschinist legt es so an und warnt bei
einem unverschlüsselten.

### Prüfen ohne echte Geräte

Die Tests laufen ohne Hardware: gegen einen nachgestellten BMC, einen SSH-Dienst im Testlauf und aufgezeichnete
Antworten. Der Zeitgeber läuft in den Tests nicht mit. Was nur an echten Geräten zu prüfen ist (Sensoren der
Supermicro-Platinen, Konsole, Synology), steht je Etappe unter «Offen» – und wird an einem Server
geprüft, der dafür aus- und eingeschaltet werden darf (Frage 4).

## 5. Etappen

| Etappe | Inhalt | Stand |
|---|---|---|
| E0 | Gerüst aus Fünfliber: Anmeldung, Benutzer, Rechte je Modul, vier Sprachen, zweiter Faktor, leeres Dashboard, Installer und Dienst, CI auf x64 und ARM | gebaut (0.1.0) |
| E1 | Systeme und Gruppen erfassen; Zugangsdaten verschlüsselt; Protokoll der Eingriffe; Zeitgeber und Aufträge; Sicherung und Wiederherstellung mit Borg | gebaut (0.2.0) |
| E2 | BMC lesen über IPMI oder Redfish: Zustand, Sensoren, Netzteile, Stromaufnahme, Ereignisprotokoll, Seriennummern; Verlauf; Kacheln auf dem Dashboard | gebaut (0.4.0); an Platinen der Baureihen X12 und X13 geprüft, Rest siehe Frage 14 |
| E3 | BMC schalten und einstellen: ein, herunterfahren, aus, Reset, Startgerät, Lampe, Gehäusekontakt; Lüfter-Betriebsart, Verhalten nach Stromausfall, Ereignisprotokoll leeren; Netzwerk des BMC anzeigen – über IPMI und Redfish | gebaut (0.6.0). Am echten Gerät geprüft: Lampe und Startgerät; alles andere nur gegen nachgestellte BMC. Nicht gebaut: Netzwerk des BMC ändern, Grenzwerte der Sensoren (Frage 15) |
| E4 | Watchdog I und Benachrichtigungen: Erreichbarkeit von aussen (Ping, Ports), Regeln auf den Zustand des BMC, Kanäle E-Mail und Gotify, Ruhezeit, Wartung, Wiederholung | gebaut (0.7.0). Geprüft gegen einen nachgestellten Mailserver und ein nachgestelltes Gotify; an echten Diensten siehe Frage 16. Nicht gebaut: «Wer überwacht den Maschinisten?» (Aufruf einer fremden Adresse) |
| E5 | Textkonsole im Browser (Serial over LAN), Anleitung je Server, Absprung zur Weboberfläche des BMC | gebaut (0.8.0). Geprüft gegen die Konsole des nachgestellten ipmitool und an drei echten Servern (Baureihen X12 und X13): Verbindung über den BMC und Anmeldung am Betriebssystem. Rest siehe Frage 17 |
| E6 | Grafische Konsole im Browser: je Platine über die VNC-Variante des BMC oder durchgereicht aus dessen eigener Konsole; Tastatur, Maus, Tastenkombinationen | Stufe 1 gebaut (0.9.0), dabei bleibt es (Entscheid 12): Absprung in die Konsole des BMC mit Einmal-Schlüssel über Redfish (Entscheid 11). Geprüft gegen einen nachgestellten BMC und an einem echten Server (Baureihe X12): Die Konsole öffnet sich und zeigt das Bild. Rest siehe Frage 18 |
| E7 | Linux lesen: SSH-Zugang einrichten, Kennzahlen, Verlauf, ausstehende Updates; SSH-Terminal für Administratoren | gebaut (0.10.2), ohne das SSH-Terminal (Entscheid 13). Geprüft gegen ein nachgestelltes ssh und an drei echten Proxmox-Servern: einrichten, Schlüssel bestätigen, lesen, ZFS-Pools, Skript erneuern. Rest siehe Frage 19 |
| E8 | Updates für Linux: einspielen, Gruppen und Reihenfolge, Neustart, Zeitplan, Protokoll | Gebaut. Teil 1 (0.12.0): an einem Server Listen laden, einspielen (alle, nur Sicherheit, vollständig), neu starten, mit Freigabe auf dem Server (Entscheid 15). Teil 2 (0.13.0): Aufräumen nach jedem Lauf (Entscheid 16), Pakete sperren, Update-Pläne für mehrere Server in fester Reihenfolge mit Zeitplan, Wartungsfenster und Neustart bei Bedarf (Datenbank Schritt 9). Geprüft gegen ein nachgestelltes ssh; die Programme für den Server prüft das CI an einem echten Linux. An echten Raspberry Pi geprüft sind Teil 1 und aus Teil 2 das Aufräumen und ein Plan auf Knopfdruck; Zeitplan, Neustart im Plan und Sperren an keinem echten Server. Rest siehe Frage 20 |
| E9 | Synology DS1823xs+: SNMP, SSH, DSM, Wake-on-LAN | Teil 1 gebaut (0.14.0): lesen über SNMP Version 3 (Entscheid 17), Störungen daraus, Wake-on-LAN, Datenbank Schritt 10. Geprüft gegen ein nachgestelltes snmpbulkwalk und – mit den echten Programmen von net-snmp – gegen einen SNMP-Dienst auf dem eigenen Rechner, der erfundene Synology-Werte nennt. An einer echten Synology gelesen und daran berichtigt (0.14.1, Datenbank Schritt 11; Frage 21). Herunterfahren und Neustart werden nicht gebaut (Entscheid 21) |
| E10 | Watchdog II: Regeln auf Werte des Betriebssystems, automatische Eingriffe (Dienst, Neustart, IPMI-Reset) | Gebaut. Teil 1 (0.15.0): sechs Regeln für Linux-Server mit Störung und Meldung, einstellbare Schwellen, Lebenszeichen von Maschinist selbst. Teil 2 (0.16.0): fehlgeschlagene Dienste neu starten, auf Knopfdruck und – je System einschaltbar – von selbst (Entscheid 18; Datenbank Schritt 12; `maschinist-pflegen` Fassung 4). Geprüft gegen das nachgestellte ssh; das Programm für den Server prüft das CI an einem echten Linux. An eigenen Servern nicht geprüft |
| E11 | Anwendungen: überwachen, Aktionen, Protokolle, Konfiguration mit Fassungen und Rückweg | Teil 1 gebaut (0.17.0): Dienst und Adresse überwachen, Störungen, starten/stoppen/neu starten/neu laden, Protokoll lesen; der Server gibt je Dienst frei (Entscheid 19; Datenbank Schritt 13; `maschinist-lesen` 7, `maschinist-pflegen` 5). Geprüft gegen das nachgestellte ssh und Web-Dienste auf dem eigenen Rechner; die Programme für den Server prüft das CI an einem echten Linux. An einem eigenen Server geprüft (2026-12-13): Dienst lesen, freigeben, Protokoll lesen; dabei zwei Dinge berichtigt – der Hinweis, wenn dem Server die Freigabe zum Ändern fehlt (0.17.1), und «Neu laden» nur bei Diensten, die es können (0.17.2, `maschinist-lesen` 8). Am eigenen Server noch nicht gelaufen: starten, stoppen, neu starten; die Prüfung einer Adresse. Teil 2 gebaut (0.19.0; Entscheid 20): Konfigurationsdateien lesen und schreiben mit Vergleich, 30 Fassungen und Rückweg, eigene Aktionen – je Datei und Aktion vom Server freigegeben (`/etc/maschinist/dateien`, `/etc/maschinist/aktionen`); Datenbank Schritt 15; Skripte `maschinist-lesen` 9 und `maschinist-pflegen` 6. Geprüft gegen nachgestellte Server; an echtem Linux prüft das CI Freigaben, Lesen, Schreiben und Aktionen |
| E12 | Vorlagen: speichern, anwenden, aus- und einlesen; mitgelieferte Vorlagen; Parameter als Formular | Gebaut (0.18.0; Entscheid 24): Vorlagen mit Platzhaltern und Parametern, anlegen von Hand, als Kopie oder aus einer Anwendung, anwenden auf ein System, aus- und einlesen als Datei, sieben mitgelieferte in vier Sprachen; Datenbank Schritt 14. Seit 0.19.0 nimmt eine Vorlage auch Konfigurationsdateien und die Namen von Aktionen auf. Geprüft gegen nachgestellte Server und einen Web-Dienst auf dem eigenen Rechner |
| E13 | ~~Windows: Kennzahlen, Updates, Neustart~~ | gestrichen (Entscheid 22) |
| E14 | Abschluss: Dashboard mit Kennzahlen aller Module; Schnittstelle für einen Agenten; Docker als zweiter Weg | Dashboard gebaut (0.20.0; Entscheid 25): je System eine Karte mit dem, was BMC, Betriebssystem, Gerät über SNMP, Erreichbarkeit und Anwendungen zuletzt gemeldet haben, das schlechteste Urteil zuerst; Kennzahlen, offene Störungen, nächste Läufe der Update-Pläne, letzte Sicherung – je nach Rechten des Benutzers. Agent und Docker: zurückgestellt |

Die Sicherung kommt früh (E1), weil ab dann Zugangsdaten im System liegen. Die Benachrichtigungen kommen vor den
Konsolen (E4), weil ein Lüfter, der steht, sich melden soll, sobald Maschinist ihn sieht. Die grafische Konsole
(E6) ist die Etappe mit dem grössten Risiko: Ob sie auf einer Platine läuft, zeigt erst der Versuch am echten
Gerät. Sie hält die folgenden Etappen nicht auf – geht sie auf einer Platine nicht, bleibt dort der Absprung in
die Weboberfläche des BMC oder ein Zusatzgerät.

## 6. Vorschläge für weitere Module

| Vorschlag | Inhalt | Nutzen |
|---|---|---|
| Virtualisierung | Proxmox: Container und virtuelle Maschinen sehen, starten, stoppen; **Schnappschuss vor jedem Update** und Rückweg | Macht Updates gefahrlos |
| Sicherungen | Borg-Archive überwachen: Alter der letzten Sicherung, Grösse, Prüflauf; dazu «Lebenszeichen» für nächtliche Aufträge (bleibt der Aufruf aus, gibt es Alarm) | Eine Sicherung, die still ausfällt, fällt sonst erst beim Wiederherstellen auf |
| Zertifikate und Adressen | Ablauf von TLS-Zertifikaten und Domains, DNS-Einträge | Kein abgelaufenes Zertifikat mehr |
| Strom | Unterbrechungsfreie Stromversorgung (NUT): bei Stromausfall geordnet herunterfahren, danach über IPMI in der richtigen Reihenfolge wieder einschalten. Stromaufnahme je Server als Verbrauch und Kosten | Schont Platten und Daten |
| Zeitpläne | Server nach Plan aus- und einschalten (nachts, in den Ferien) | Spart Strom |
| Inventar | Hardware, Seriennummern, Firmware-Stände, Betriebssysteme, Adressen an einem Ort; Hinweis auf veraltete Firmware | Übersicht, Garantiefälle |
| Sicherheit | Offene Sicherheitsupdates, fehlgeschlagene Anmeldungen, Zustand von Firewall und CrowdSec, offene Ports | Sieht, was sonst niemand ansieht |
| Netzwerk | Switches, Router, Zugangspunkte über SNMP | Ganzes Netz im Blick |
| Container | Docker-Container wie Anwendungen behandeln | Für Server mit Docker |
| Statusseite | Schlichte Seite nur zum Lesen: Was läuft, was ist gestört | Für Mitbenutzer ohne Konto |

## 7. Offen

| Nr. | Frage | Braucht es für |
|---|---|---|
| 1 | Wo läuft Maschinist? Er sollte nicht allein auf einem Server laufen, den er überwacht – fällt dieser aus, meldet niemand etwas. Am besten ein Raspberry Pi oder ein kleiner eigener Rechner | E0 |
| 2 | Erreicht dieser Rechner das Netz der BMC (IPMI: UDP-Port 623)? | E2 |
| 3 | Welche Supermicro-Platinen sind es (genaue Bezeichnung)? Davon hängt ab, was neben IPMI geht (Redfish), welcher Weg zur grafischen Konsole passt und was eine Lizenz verlangt | E2, E3, E6 |
| 4 | Welcher Server darf zum Prüfen aus- und eingeschaltet werden? Je BMC braucht es einen Benutzer für Maschinist | E2, E3 |
| 5 | ~~Welche Kanäle für Meldungen zuerst?~~ Beantwortet: E-Mail und Gotify (Entscheid 9) | E4 |
| 6 | ~~SSH auf den Servern: eigener Benutzer mit fester Befehlsliste oder Root?~~ Beantwortet: eigener Benutzer (Entscheid 13) | E7, E11 |
| 7 | ~~Windows: Gibt es Rechner dafür, welche Fassungen?~~ Beantwortet: Windows entfällt (Entscheid 22) | erledigt |
| 8 | ~~Synology: Soll Maschinist sie herunterfahren und neu starten können?~~ Beantwortet: nein (Entscheid 21). Updates von DSM werden weiterhin nur gemeldet, nicht angestossen | erledigt |
| 9 | ~~Rechte feiner als je Modul – je Gruppe von Systemen?~~ Beantwortet: nein, je Modul genügt (Entscheid 23) | erledigt |
| 10 | Wahl der Bibliotheken: entschieden – für SSH das Programm `ssh` (Entscheid 14), für SNMP das Programm `snmpbulkwalk` statt `pysnmp` (Entscheid 17) | erledigt |
| 11 | Mit welchen Anwendungen beginnt Modul 3? Erledigt für Teil 1: Jede Anwendung ist ein systemd-Dienst, eine Adresse oder beides – eigene Vorlagen braucht es dafür nicht | erledigt |
| 12 | Agent auf den Servern (Entscheid 2: später möglich) und Docker als zweiter Weg der Installation – zurückgestellt (Entscheid 25). Ein Agent würde vor allem Server abdecken, die Maschinist über SSH nicht erreicht | später |
| 13 | ~~Grafische Konsole: Java oder Fenster im Browser?~~ Beantwortet am Gerät: Die BMC der Baureihen X12 und X13 haben eine Konsole im Browser (Weg 2). Offen bleibt: ISO-Datei als virtuelles Laufwerk einlegen | E6 |
| 14 | BMC an echten Geräten, Rest: die dritte Supermicro-Platine (ältere Baureihen antworten langsamer, nennen Grenzen und Zustände teils anders und haben oft kein Redfish); der Text zu einem ausgefallenen Netzteil ist auf beiden Wegen nur nachgestellt geprüft; Schaltbefehle, Lüfter-Betriebsart und das Leeren des Ereignisprotokolls sind an keinem echten Gerät geprüft. Geklärt ist, warum der BMC der X13-Platine Konten über IPMI ablehnte: Dort war die Supermicro-Einstellung «SMC RAKP» eingeschaltet – dann nimmt der BMC nur Supermicros eigene Programme an | E2, E3 |
| 15 | Einstellungen des BMC, die bewusst fehlen: das Netzwerk des BMC ändern (wer sich vertippt, sperrt sich aus – Maschinist zeigt es nur an) und die Grenzwerte der Sensoren ändern (nützlich etwa für langsam drehende Lüfter, geht einheitlich nur über IPMI). Ob und wie das kommen soll, ist offen. Das Verhalten nach einem Stromausfall bieten die geprüften BMC über Redfish nicht an, nur über IPMI | E3 |
| 16 | Meldungen an echten Diensten: Der Versand ist nur gegen nachgestellte Dienste geprüft. Am echten Mailserver und am echten Gotify-Server zeigt die Probe-Meldung des Kanals, ob Adresse, Anmeldung, Verschlüsselung und Schlüssel stimmen. Offen ist auch, ob Ping auf dem Rechner von Maschinist ohne besondere Rechte geht (unter Debian üblicherweise ja) | E4 |
| 17 | Textkonsole an echten Geräten, Rest: Verbindung und Anmeldung am Betriebssystem gehen an drei Servern. Ungeprüft ist, ob Start und BIOS in der Konsole erscheinen, und die Knöpfe für Del, F2, F11 und F12: Sie senden die Schreibweise für die Terminalart VT-UTF8; ein BIOS mit anderer Einstellung versteht sie nicht | E5 |
| 18 | ~~Grafische Konsole an echten Geräten: Genügt Stufe 1?~~ Beantwortet (Entscheid 12): Die Konsole öffnet sich in einem neuen Fenster und lässt sich bedienen; es bleibt bei Stufe 1. Bekannt: In einem Browser, der nicht Chrome oder Edge ist, zeigt die Seite des Herstellers beim Öffnen jedes Mal einen Hinweis zur Videoaufzeichnung, der mit einem Klick geschlossen ist. Ungeprüft: die Baureihe X13 und wie lange der Schlüssel gilt | E6 |
| 19 | Linux lesen an echten Servern, Rest: Drei Proxmox-Server (Debian 13) sind mit den gezeigten Befehlen eingerichtet und werden gelesen, samt der Belegung ihrer ZFS-Pools; das Skript lief auch im CI unter Ubuntu und von Hand unter Debian 13 auf ARM. Ungeprüft: Server mit eigener Einschränkung der SSH-Benutzer (`AllowUsers`), andere Distributionen, ein Server mit ausstehenden Sicherheitsupdates. Die Zahl der Updates stammt aus den Paketlisten, die der Server schon hat; neu geladen werden sie erst mit E8 | E7 |
| 20 | Updates an echten Servern, Rest: An zwei Raspberry Pi (Raspberry Pi OS) sind Freigabe, Paketlisten laden, Läufe mit 37 und 95 eingespielten Paketen samt neuem Kernel, der Neustart, das Erkennen zurückgehaltener Pakete und der vollständige Lauf (ersetzte je eine Bibliothek) gelaufen; im CI läuft der Ablauf an Ubuntu und spielt dort ein Paket ein. Aus Teil 2 ist an einem Raspberry Pi das Aufräumen als eigener Lauf gelaufen (sechs Pakete eines alten Kernels entfernt, wie beim Lesen vorhergesagt). Ein Plan mit zwei Raspberry Pi lief auf Knopfdruck in der festgelegten Reihenfolge durch (vollständig, je mit Aufräumen danach; es stand nichts aus) und meldete sein Ergebnis über Gotify und E-Mail. Ungeprüft an echten Servern: ein Plan, der von selbst nach Zeitplan beginnt, der Neustart im Plan mit dem Warten auf die Rückkehr, das Ende des Wartungsfensters, das Sperren, Proxmox (`dist-upgrade`), der Lauf «nur Sicherheit», ein Lauf, der den SSH-Dienst selbst erneuert, und Server, deren Pakete beim Einspielen etwas fragen. Offen bei den Plänen: Ein Plan kennt Server, keine Gruppen – wer einer Gruppe einen Server hinzufügt, trägt ihn im Plan nach; ein Proxmox-Verbund wird nicht eigens behandelt (keine Migration vor dem Neustart); Pakete lassen sich je Server sperren, nicht für mehrere auf einmal | E8 |
| 21 | Synology am echten Gerät: gelesen an einer DS1823xs+ mit DSM 7 (2026-12-13) – alle Angaben kommen, auch Gesundheit und Lebensdauer der Platten; eine Runde dauert 0,4 Sekunden. Drei Abweichungen von der Annahme, behoben in 0.14.1: Unter einem Volume blendet Synology Ordner ein zweites Mal ein, die wie eigene Volumes aussahen (jetzt zählt nur das Volume selbst; Datenbank Schritt 11 entfernt die überzähligen Messwerte); die Tabelle der Speicherpools führt auch die Volumes (jetzt gekennzeichnet; ein ganz zugeteilter Pool steht bei 100 % und ist kein Mangel); mit Open vSwitch steht jede Netzwerkkarte doppelt da (jetzt jede Hardware-Adresse einmal). Offen: ein echter Mangel (beeinträchtigter Pool, ausgefallene Platte) ist nur nachgestellt geprüft; das Wecken über das Netz ist nicht ausprobiert; Erweiterungseinheiten gibt es an diesem Gerät keine | E9 |
| 22 | Automatische Eingriffe: entschieden (Entscheid 18) – nur der Dienst-Neustart. Offen bleibt die Prüfung an echten Servern: ein wirklich fehlgeschlagener Dienst, der Neustart von selbst samt Meldung, die Obergrenze über einen Tag | E10 |
| 23 | Anwendungen, zweiter Teil: gebaut (Entscheid 20). Am echten Server ist aus Teil 1 gelaufen: Zustand lesen, Protokoll lesen, neu starten, und dass «Neu laden» bei einem Dienst wegfällt, der es nicht kann. Ungeprüft an echten Servern: stoppen und starten, die Prüfung einer Adresse samt Zertifikat, eine Störung einer Anwendung bis zur Meldung – und aus Teil 2 alles: Freigaben lesen, eine Datei lesen und schreiben, der Rückweg nach einem gescheiterten Neustart, eine Aktion auslösen. Offen: einzelne Werte als Formular, Prüfbefehl vor dem Neustart | E11 |
| 24 | Updates von Anwendungen (Entscheid 26) an echten Servern: nichts davon ist dort gelaufen. Im CI läuft an echtem Linux der eigene Lauf einer Aktion (starten, anhängen, Stand ab einer Stelle, Rückgabe, kein Neustart währenddessen). Ungeprüft sind die Hüllen um fremde Update-Skripte (Beispiele im README): Das Skript von mailcow kennt `--check` und `--force`; der Befehl `update` der Proxmox-Hilfsskripte lädt sein Skript bei jedem Aufruf aus dem Netz und kann bei einem grossen Versionssprung eine Konsole verlangen. Vorlagen kennen die Rollen der Aktionen noch nicht | E11 |
