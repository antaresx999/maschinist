#!/bin/sh
# maschinist-pflegen – was Maschinist auf diesem Server ändern darf. Läuft als root.
#
# Aufgerufen wird es nie direkt über SSH, sondern von maschinist-lesen über eine sudo-Regel, die genau dieses eine
# Programm erlaubt:
#     maschinist ALL=(root) NOPASSWD: /usr/local/sbin/maschinist-pflegen
# Es nimmt nur die Aufträge an, die hier stehen, und prüft jede Angabe selbst noch einmal:
#   listen                         Paketlisten neu laden (apt-get update)
#   einspielen alles|sicherheit|voll|aufraeumen
#                                  Updates einspielen und aufräumen – als eigener Dienst von systemd, der zu Ende
#                                  läuft, auch wenn die Verbindung abbricht oder der SSH-Dienst selbst erneuert wird
#   sperren <Paket>                ein Paket von Updates ausnehmen (apt-mark hold)
#   entsperren <Paket>             es wieder zulassen (apt-mark unhold)
#   dienst <Name>.service          einen Dienst neu starten – nur, wenn er fehlgeschlagen ist.
#   app start|stop|restart|reload <Dienst>
#                                  einen Dienst schalten – nur, wenn er in /etc/maschinist/dienste steht. Diese Liste
#                                  führt der Administrator dieses Servers: je Zeile ein Dienst. Was dort nicht steht,
#                                  schaltet dieses Programm nicht, was auch immer Maschinist verlangt.
#   protokoll <Dienst> [<Zeilen>]  die letzten Zeilen des Protokolls (journal) eines Dienstes aus dieser Liste
#   datei lesen <Pfad>             eine Datei lesen – nur, wenn sie in /etc/maschinist/dateien steht: je Zeile ein
#                                  ganzer Pfad. Nur gewöhnliche Dateien bis 256 KiB; kein Verweis, auch nicht auf dem
#                                  Weg dorthin. Der Inhalt geht base64-kodiert hinaus.
#   datei schreiben <Pfad> <Prüfsumme>
#                                  dieselbe Datei neu schreiben. Der Inhalt kommt base64-kodiert über die
#                                  Standardeingabe; geschrieben wird nur, wenn die Datei noch die genannte Prüfsumme
#                                  (SHA-256) hat – sonst hat sie inzwischen jemand geändert. Besitzer und Rechte
#                                  bleiben; die neue Fassung ersetzt die alte in einem Zug.
#   aktion <Name>                  eine Aktion auslösen – nur, wenn sie in /etc/maschinist/aktionen steht: je Zeile ein
#                                  Name und dahinter der Befehl. Den Befehl legt allein diese Liste fest; Maschinist
#                                  nennt nur den Namen. Er läuft als root, höchstens 110 Sekunden.
#   starten <Name>                 dieselbe Aktion als eigener Dienst von systemd: Sie läuft zu Ende, auch wenn die
#                                  Verbindung abbricht, und darf bis zu zwei Stunden dauern – für das Update einer
#                                  Anwendung. Läuft sie schon, wird keine zweite gestartet.
#   verlauf <Name> <Stelle>        Stand des jüngsten Laufs dieser Aktion und seine Ausgabe ab der genannten Stelle
#   stand <Stelle>                 Stand dieses Laufs und seine Ausgabe ab der genannten Stelle (in Bytes)
#   neustart                       Neustart in drei Sekunden – nicht, solange ein Update oder eine Aktion läuft
#
# Beim Einspielen bleiben eigene Konfigurationsdateien, wie sie sind; Rückfragen der Pakete gibt es keine.
# «alles» entfernt keine Pakete (upgrade mit neuen Paketen) – ausser unter Proxmox, das «dist-upgrade» verlangt.
# «voll» ist überall «dist-upgrade»: Es spielt auch ein, was apt sonst zurückhält, weil dafür andere Pakete entfernt
# oder ersetzt werden müssen. «sicherheit» spielt nur ein, was aus einer Quelle für Sicherheitsupdates stammt.
# Nach jedem gelungenen Einspielen räumt der Lauf auf: «autoremove» entfernt Pakete, die als Abhängigkeit kamen und
# die niemand mehr braucht (etwa alte Kernel), «autoclean» löscht heruntergeladene Paketdateien, die es so nicht
# mehr gibt. «aufraeumen» tut nur das.
# Stand und Ausgabe der Läufe liegen unter /var/lib/maschinist-pflegen; die zehn jüngsten bleiben.
#
# Teil von Maschinist, freie Software unter der GPL-3.0.

VERSION=7
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

DIR=/var/lib/maschinist-pflegen
LISTE=/etc/maschinist/dienste
DATEIEN=/etc/maschinist/dateien
AKTIONEN=/etc/maschinist/aktionen
GROESSE=262144      # grösser ist keine Konfigurationsdatei
LANGE=7200          # so viele Sekunden hat eine Aktion, die als eigener Dienst läuft
UNIT=maschinist-update
SELF=/usr/local/sbin/maschinist-pflegen
STUECK=65536        # so viel Ausgabe geht höchstens in einer Antwort hinaus

deny() {
    echo "maschinist-pflegen: Dieser Auftrag ist nicht erlaubt." >&2
    exit 64
}

if [ "$(id -u)" != 0 ]; then
    echo "maschinist-pflegen: Dieses Programm läuft nur als root." >&2
    exit 77
fi

dienstname() {
    case "$1" in *.service) ;; *) return 1 ;; esac
    case "$1" in [!A-Za-z0-9]*|*[!A-Za-z0-9@_.:-]*) return 1 ;; esac
    [ "${#1}" -le 200 ]
}

# Der Name einer Datei: ein ganzer Pfad aus Buchstaben, Ziffern und . _ @ + , - ohne «.» und «..» als Teil und ohne
# Leerzeichen – so lässt er sich nicht missverstehen, weder hier noch in einer Liste.
dateiname() {
    case "$1" in /*) ;; *) return 1 ;; esac
    case "$1" in *[!A-Za-z0-9._@+,/-]*|*//*|*/|*/./*|*/../*|*/.|*/..) return 1 ;; esac
    [ "${#1}" -le 400 ]
}

# Der Name einer Aktion: Kleinbuchstaben, Ziffern, _ und -, beginnt mit einem Buchstaben
aktionsname() {
    case "$1" in ''|[!a-z]*|*[!a-z0-9_-]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

# Eine Liste des Servers zählt nur, wenn sie root gehört und sonst niemand sie ändern kann.
sicher() {
    [ -f "$1" ] && [ -z "$(find "$1" -maxdepth 0 \( ! -user root -o -perm /022 \) 2>/dev/null)" ]
}

# Steht der Dienst in der Liste dieses Servers?
freigegeben() {
    sicher "$LISTE" && grep -qxF -- "$1" "$LISTE"
}

verb=${1:-}
arg=${2:-}
case "$#:$verb" in
    1:listen|1:neustart) ;;
    2:einspielen)
        case "$arg" in alles|sicherheit|voll|aufraeumen) ;; *) deny ;; esac ;;
    2:sperren|2:entsperren)
        case "$arg" in ''|[!a-z0-9]*|*[!a-z0-9+.:-]*) deny ;; esac
        [ "${#arg}" -le 100 ] || deny ;;
    2:dienst|2:protokoll)
        dienstname "$arg" || deny ;;
    3:protokoll)
        dienstname "$arg" || deny
        case "$3" in ''|*[!0-9]*) deny ;; esac
        [ "${#3}" -le 4 ] || deny ;;
    3:app)
        case "$arg" in start|stop|restart|reload) ;; *) deny ;; esac
        dienstname "$3" || deny ;;
    2:stand)
        case "$arg" in ''|*[!0-9]*) deny ;; esac
        [ "${#arg}" -le 12 ] || deny ;;
    3:datei)
        [ "$arg" = lesen ] || deny
        dateiname "$3" || deny ;;
    4:datei)
        [ "$arg" = schreiben ] || deny
        dateiname "$3" || deny
        case "$4" in *[!0-9a-f]*) deny ;; esac
        [ "${#4}" -eq 64 ] || deny ;;
    2:aktion|2:starten)
        aktionsname "$arg" || deny ;;
    3:verlauf)
        aktionsname "$arg" || deny
        case "$3" in ''|*[!0-9]*) deny ;; esac
        [ "${#3}" -le 12 ] || deny ;;
    3:_aktion)      # so ruft sich das Programm selbst auf, als Dienst von systemd
        case "$2" in ''|*[!0-9-]*) deny ;; esac
        aktionsname "$3" || deny ;;
    3:_lauf)        # so ruft sich das Programm selbst auf, als Dienst von systemd
        case "$2" in ''|*[!0-9-]*) deny ;; esac
        case "$3" in alles|sicherheit|voll|aufraeumen) ;; *) deny ;; esac ;;
    *) deny ;;
esac

if [ "$verb" = app ] || [ "$verb" = protokoll ]; then
    unit=$arg
    [ "$verb" = app ] && unit=$3
    if ! freigegeben "$unit"; then
        echo "maschinist-pflegen: Der Dienst $unit ist auf diesem Server nicht freigegeben (steht nicht in $LISTE)." >&2
        exit 67
    fi
    if [ "$verb" = app ]; then
        out=$(systemctl "$arg" "$unit" 2>&1)
        echo "rueckgabe=$?"
        echo "zustand=$(systemctl is-active "$unit" 2>/dev/null)"
        echo "[ausgabe]"
        printf '%s\n' "$out"
        echo "[ende]"
        exit 0
    fi
    zeilen=${3:-100}
    [ "$zeilen" -le 500 ] || zeilen=500
    [ "$zeilen" -ge 1 ] || zeilen=1
    echo "rueckgabe=0"
    echo "[ausgabe]"
    journalctl -u "$unit" -n "$zeilen" --no-pager -o short-iso 2>&1
    echo "[ende]"
    exit 0
fi

if [ "$verb" = datei ]; then
    pfad=$3
    if ! sicher "$DATEIEN" || ! grep -qxF -- "$pfad" "$DATEIEN"; then
        echo "maschinist-pflegen: Die Datei $pfad ist auf diesem Server nicht freigegeben (steht nicht in $DATEIEN)." >&2
        exit 67
    fi
    # Nur eine gewöhnliche Datei unter genau diesem Namen. Ein Verweis – auch einer auf dem Weg dorthin – könnte auf
    # etwas zeigen, das niemand freigegeben hat.
    if [ -L "$pfad" ] || [ ! -f "$pfad" ] || [ "$(realpath -- "$pfad" 2>/dev/null)" != "$pfad" ]; then
        echo "maschinist-pflegen: $pfad gibt es nicht als gewöhnliche Datei." >&2
        exit 72
    fi
    summe() { sha256sum < "$1" | cut -d ' ' -f 1; }
    groesse() { wc -c < "$1" | tr -d ' '; }
    if [ "$arg" = lesen ]; then
        if [ "$(groesse "$pfad")" -gt "$GROESSE" ]; then
            echo "maschinist-pflegen: $pfad ist grösser als $((GROESSE / 1024)) KiB." >&2
            exit 72
        fi
        echo "rueckgabe=0"
        echo "groesse=$(groesse "$pfad")"
        echo "sha256=$(summe "$pfad")"
        echo "besitzer=$(stat -c %U:%G "$pfad")"
        echo "rechte=$(stat -c %a "$pfad")"
        echo "geaendert=$(stat -c %Y "$pfad")"
        echo "[ausgabe]"
        base64 < "$pfad"
        echo "[ende]"
        exit 0
    fi
    if [ "$(summe "$pfad")" != "$4" ]; then
        echo "maschinist-pflegen: $pfad hat sich inzwischen geändert – nichts geschrieben." >&2
        exit 68
    fi
    # Die neue Fassung entsteht daneben, unter einem Namen mit Punkt am Anfang, und ersetzt die alte in einem Zug.
    neu=$(mktemp "$(dirname "$pfad")/.maschinist.XXXXXX") || exit 73
    trap 'rm -f "$neu"' EXIT
    if ! head -c $((GROESSE * 2)) | base64 -d > "$neu" 2>/dev/null; then
        echo "maschinist-pflegen: Der neue Inhalt ist nicht lesbar angekommen – nichts geschrieben." >&2
        exit 72
    fi
    if [ "$(groesse "$neu")" -gt "$GROESSE" ]; then
        echo "maschinist-pflegen: Der neue Inhalt ist grösser als $((GROESSE / 1024)) KiB – nichts geschrieben." >&2
        exit 72
    fi
    if ! chown --reference="$pfad" "$neu" || ! chmod --reference="$pfad" "$neu" || ! mv -f "$neu" "$pfad"; then
        echo "maschinist-pflegen: $pfad liess sich nicht schreiben." >&2
        exit 73
    fi
    echo "rueckgabe=0"
    echo "groesse=$(groesse "$pfad")"
    echo "sha256=$(summe "$pfad")"
    echo "[ende]"
    exit 0
fi

# Der Befehl einer Aktion, wie ihn die Liste dieses Servers festlegt – leer, wenn sie dort nicht steht oder die Liste nicht zählt
befehl_von() {
    sicher "$AKTIONEN" || return 0
    awk -v name="$1" '$1 == name && NF >= 2 { sub(/^[ \t]*[^ \t]+[ \t]+/, ""); print; exit }' "$AKTIONEN"
}

# Stand eines Laufs und seine Ausgabe ab einer Stelle: Kennung, Datei der Ausgabe, Dienst von systemd, Stelle
zeige_lauf() {
    log="$DIR/$2-$1.log"
    size=$(wc -c < "$log" 2>/dev/null | tr -d ' ')
    size=${size:-0}
    echo "auftrag=$1"
    if [ -r "$DIR/$2-$1.ende" ]; then
        echo "laeuft=0"
        echo "rueckgabe=$(cat "$DIR/$2-$1.ende")"
    elif systemctl is-active --quiet "$3.service"; then
        echo "laeuft=1"
    else                    # weder fertig noch im Gang: etwa durch einen Neustart mittendrin
        echo "laeuft=0"
        echo "rueckgabe=abgebrochen"
    fi
    from=$4
    [ "$from" -le "$size" ] || from=$size
    left=$((size - from))
    [ "$left" -le "$STUECK" ] || left=$STUECK
    echo "bis=$((from + left))"
    echo "gesamt=$size"
    echo "[ausgabe]"
    if [ "$left" -gt 0 ]; then tail -c "+$((from + 1))" "$log" | head -c "$left"; fi
    echo
    echo "[ende]"
}

if [ "$verb" = aktion ] || [ "$verb" = starten ]; then
    befehl=$(befehl_von "$arg")
    if [ -z "$befehl" ]; then
        echo "maschinist-pflegen: Die Aktion $arg ist auf diesem Server nicht freigegeben (steht nicht in $AKTIONEN)." >&2
        exit 67
    fi
fi

if [ "$verb" = starten ]; then
    mkdir -p "$DIR" && chmod 700 "$DIR" || exit 73
    dienst="maschinist-aktion-$arg"
    if systemctl is-active --quiet "$dienst.service" && [ -r "$DIR/aktion-$arg.aktuell" ]; then      # sie läuft schon: Maschinist hängt sich an
        echo "auftrag=$(cat "$DIR/aktion-$arg.aktuell")"
        echo "neu=0"
        echo "[ende]"
        exit 0
    fi
    id=$(date +%Y%m%d-%H%M%S)
    : > "$DIR/aktion-$arg-$id.log"
    rm -f "$DIR/aktion-$arg-$id.ende"
    echo "$id" > "$DIR/aktion-$arg.aktuell"
    systemctl reset-failed "$dienst.service" 2>/dev/null
    if ! systemd-run --quiet --collect --unit="$dienst" --description="Maschinist: Aktion $arg" "$SELF" _aktion "$id" "$arg"; then
        echo "maschinist-pflegen: Die Aktion liess sich nicht starten." >&2
        exit 70
    fi
    echo "auftrag=$id"
    echo "neu=1"
    echo "[ende]"
    ls -1t "$DIR"/aktion-"$arg"-*.log 2>/dev/null | tail -n +6 | while read -r old; do rm -f "$old" "${old%.log}.ende"; done
    exit 0
fi

if [ "$verb" = _aktion ]; then
    id=$2
    name=$3
    exec >> "$DIR/aktion-$name-$id.log" 2>&1 < /dev/null
    # Ein Dienst von systemd kennt kein Heimverzeichnis; Update-Skripte erwarten meist das von root, wie an der Konsole.
    [ -n "${HOME:-}" ] || HOME=/root
    export HOME
    # Der Befehl stammt aus der Liste dieses Servers, nie von Maschinist – hier noch einmal nachgelesen.
    befehl=$(befehl_von "$name")
    if [ -z "$befehl" ]; then
        echo "Die Aktion $name ist nicht mehr freigegeben."
        rc=67
    else
        ( cd / && umask 022 && exec timeout "$LANGE" sh -c "$befehl" )
        rc=$?
        [ "$rc" -ne 124 ] || echo "== Nach $((LANGE / 60)) Minuten abgebrochen."
    fi
    echo "$rc" > "$DIR/aktion-$name-$id.ende"
    exit "$rc"
fi

if [ "$verb" = verlauf ]; then
    id=$(cat "$DIR/aktion-$arg.aktuell" 2>/dev/null)
    case "$id" in
        ''|*[!0-9-]*)       # diese Aktion ist hier noch nie als Lauf gestartet worden
            echo "auftrag="
            echo "[ende]"
            exit 0 ;;
    esac
    zeige_lauf "$id" "aktion-$arg" "maschinist-aktion-$arg" "$3"
    exit 0
fi

if [ "$verb" = aktion ]; then
    aus=$(mktemp) || exit 73
    trap 'rm -f "$aus"' EXIT
    # Der Befehl stammt aus der Liste dieses Servers, nie von Maschinist. Er hat 110 Sekunden und bekommt keine Eingabe.
    ( cd / && umask 022 && exec timeout 110 sh -c "$befehl" ) > "$aus" 2>&1 < /dev/null
    echo "rueckgabe=$?"
    echo "[ausgabe]"
    tail -c "$STUECK" "$aus"
    echo
    echo "[ende]"
    exit 0
fi

if [ "$verb" = dienst ]; then
    if ! systemctl is-failed --quiet "$arg"; then
        echo "maschinist-pflegen: Der Dienst $arg ist nicht fehlgeschlagen – nichts getan." >&2
        exit 66
    fi
    systemctl reset-failed "$arg" 2>/dev/null
    out=$(systemctl restart "$arg" 2>&1)
    rc=$?
    echo "rueckgabe=$rc"
    echo "zustand=$(systemctl is-active "$arg" 2>/dev/null)"
    echo "[ausgabe]"
    printf '%s\n' "$out"
    echo "[ende]"
    exit 0
fi

if ! command -v apt-get >/dev/null 2>&1 && [ "$verb" != stand ] && [ "$verb" != neustart ]; then
    echo "maschinist-pflegen: Auf diesem Server gibt es kein apt." >&2
    exit 69
fi
mkdir -p "$DIR" && chmod 700 "$DIR" || exit 73

running() {
    systemctl is-active --quiet "$UNIT.service"
}

if [ "$verb" = listen ]; then
    out=$(apt-get update 2>&1)
    echo "rueckgabe=$?"
    echo "[ausgabe]"
    printf '%s\n' "$out"
    echo "[ende]"
    exit 0
fi

if [ "$verb" = sperren ] || [ "$verb" = entsperren ]; then
    if [ "$verb" = sperren ]; then out=$(apt-mark hold "$arg" 2>&1); else out=$(apt-mark unhold "$arg" 2>&1); fi
    echo "rueckgabe=$?"
    echo "[ausgabe]"
    printf '%s\n' "$out"
    echo "[ende]"
    exit 0
fi

if [ "$verb" = einspielen ]; then
    if running && [ -r "$DIR/aktuell" ]; then       # es läuft schon einer: Maschinist hängt sich an
        echo "auftrag=$(cat "$DIR/aktuell")"
        echo "neu=0"
        echo "[ende]"
        exit 0
    fi
    id=$(date +%Y%m%d-%H%M%S)
    : > "$DIR/lauf-$id.log"
    rm -f "$DIR/lauf-$id.ende"
    echo "$id" > "$DIR/aktuell"
    systemctl reset-failed "$UNIT.service" 2>/dev/null
    if ! systemd-run --quiet --collect --unit="$UNIT" --description="Maschinist: Updates einspielen" "$SELF" _lauf "$id" "$arg"; then
        echo "maschinist-pflegen: Der Lauf liess sich nicht starten." >&2
        exit 70
    fi
    echo "auftrag=$id"
    echo "neu=1"
    echo "[ende]"
    ls -1t "$DIR"/lauf-*.log 2>/dev/null | tail -n +11 | while read -r old; do rm -f "$old" "${old%.log}.ende"; done
    exit 0
fi

if [ "$verb" = _lauf ]; then
    id=$2
    mode=$3
    exec >> "$DIR/lauf-$id.log" 2>&1
    DEBIAN_FRONTEND=noninteractive
    APT_LISTCHANGES_FRONTEND=none
    NEEDRESTART_MODE=l          # was nach dem Update neu zu starten wäre, wird nur genannt, nicht von selbst neu gestartet
    export DEBIAN_FRONTEND APT_LISTCHANGES_FRONTEND NEEDRESTART_MODE
    # ohne Rückfragen; eigene Konfigurationsdateien bleiben; ist die Paketverwaltung gerade belegt, bis zu zehn Minuten warten
    opts="-y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
    rc=0
    if [ "$mode" != aufraeumen ]; then
        echo "== Paketlisten neu laden"
        apt-get update
        rc=$?
    fi
    if [ "$rc" -eq 0 ] && [ "$mode" != aufraeumen ]; then
        if [ "$mode" = sicherheit ]; then
            echo "== Sicherheitsupdates einspielen"
            pkgs=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR > 1 { split($2, part, " "); if (part[1] ~ /security/) print $1 }')
            if [ -z "$pkgs" ]; then
                echo "Es stehen keine Sicherheitsupdates aus."
            else
                # shellcheck disable=SC2086
                apt-get $opts install --only-upgrade $pkgs
                rc=$?
            fi
        elif [ "$mode" = voll ]; then
            echo "== Updates vollständig einspielen (dist-upgrade)"
            # shellcheck disable=SC2086
            apt-get $opts dist-upgrade
            rc=$?
        elif command -v pveversion >/dev/null 2>&1; then
            echo "== Updates einspielen (Proxmox: dist-upgrade)"
            # shellcheck disable=SC2086
            apt-get $opts dist-upgrade
            rc=$?
        else
            echo "== Updates einspielen"
            # shellcheck disable=SC2086
            apt-get $opts upgrade --with-new-pkgs
            rc=$?
        fi
    fi
    if [ "$rc" -eq 0 ]; then
        echo "== Aufräumen: Pakete entfernen, die niemand mehr braucht (autoremove)"
        # shellcheck disable=SC2086
        apt-get $opts autoremove
        rc=$?
        echo "== Aufräumen: veraltete Paketdateien löschen (autoclean)"
        # shellcheck disable=SC2086
        apt-get $opts autoclean
        clean=$?
        [ "$rc" -ne 0 ] || rc=$clean
    fi
    if [ -e /run/reboot-required ] || [ -e /var/run/reboot-required ]; then echo "== Ein Neustart ist nötig."; fi
    echo "== Fertig, Rückgabe $rc"
    echo "$rc" > "$DIR/lauf-$id.ende"
    exit "$rc"
fi

if [ "$verb" = stand ]; then
    id=$(cat "$DIR/aktuell" 2>/dev/null)
    case "$id" in
        ''|*[!0-9-]*)       # es gab noch keinen Lauf
            echo "auftrag="
            echo "[ende]"
            exit 0 ;;
    esac
    zeige_lauf "$id" lauf "$UNIT" "$arg"
    exit 0
fi

if [ "$verb" = neustart ]; then
    if running; then
        echo "maschinist-pflegen: Es läuft gerade ein Update – kein Neustart." >&2
        exit 75
    fi
    if [ -n "$(systemctl list-units --no-legend --plain --state=active,activating 'maschinist-aktion-*.service' 2>/dev/null)" ]; then
        echo "maschinist-pflegen: Es läuft gerade eine Aktion – kein Neustart." >&2
        exit 75
    fi
    if ! systemd-run --quiet --collect --unit=maschinist-neustart --on-active=3 systemctl reboot; then
        echo "maschinist-pflegen: Der Neustart liess sich nicht auslösen." >&2
        exit 70
    fi
    echo "neustart=geplant"
    echo "[ende]"
    exit 0
fi
