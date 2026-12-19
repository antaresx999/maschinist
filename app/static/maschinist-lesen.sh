#!/bin/sh
# maschinist-lesen – das einzige Programm, das Maschinist auf diesem Server starten darf.
#
# Der Benutzer, mit dem sich Maschinist anmeldet, ist in seiner Datei authorized_keys fest an dieses Programm gebunden
# (command="/usr/local/bin/maschinist-lesen"); was Maschinist verlangt, steht in SSH_ORIGINAL_COMMAND und wird nur
# angenommen, wenn es hier in der Liste steht.
#
# Aufträge, die nur lesen und nichts ändern:
#   lesen     Betriebssystem, Last, Prozessor, Arbeitsspeicher, Platten, fehlgeschlagene Dienste (dauert gut eine Sekunde)
#   updates   ausstehende Updates nach den Paketlisten, die der Server schon hat (lädt nichts neu), und welche davon
#             apt zurückhielte, weil dafür andere Pakete entfernt oder ersetzt werden müssten (nur durchgerechnet);
#             dazu die gesperrten Pakete (apt-mark hold) und die, die niemand mehr braucht (nur durchgerechnet)
#   dienste <Dienst> [<Dienst> …]   Zustand der genannten Dienste (höchstens 20), wie systemd ihn nennt, und ob der
#             Server den Dienst für Maschinist freigegeben hat
#   freigaben  welche Dateien und welche Aktionen der Server für Maschinist freigegeben hat: die Listen
#             /etc/maschinist/dateien und /etc/maschinist/aktionen, soweit sie root gehören
#
# Aufträge, die etwas ändern – nur, wenn der Server sie eigens freigibt (sudo-Regel für maschinist-pflegen):
#   listen                         Paketlisten neu laden
#   einspielen alles|sicherheit|voll|aufraeumen   Updates einspielen und aufräumen, als eigener Lauf auf dem Server
#   sperren <Paket>, entsperren <Paket>   ein Paket von Updates ausnehmen (apt-mark hold) oder wieder zulassen
#   dienst <Name>.service          einen fehlgeschlagenen Dienst neu starten
#   app start|stop|restart|reload <Dienst>   einen Dienst schalten – nur Dienste, die in /etc/maschinist/dienste stehen
#   protokoll <Dienst> [<Zeilen>]  die letzten Zeilen seines Protokolls (journal) – nur für dieselben Dienste
#   datei lesen <Pfad>             eine Datei lesen – nur Dateien, die in /etc/maschinist/dateien stehen
#   datei schreiben <Pfad> <Prüfsumme>   sie neu schreiben; der Inhalt kommt über die Standardeingabe (base64), und
#                                  geschrieben wird nur, wenn die Datei noch die genannte Prüfsumme (SHA-256) hat
#   aktion <Name>                  eine Aktion auslösen – den Befehl dazu legt der Server in /etc/maschinist/aktionen fest
#   starten <Name>                 dieselbe Aktion als eigener Lauf auf dem Server, für alles, was länger dauert
#   verlauf <Name> <Stelle>        Stand und Ausgabe des jüngsten Laufs dieser Aktion
#   stand <Stelle>                 Stand und Ausgabe dieses Laufs
#   neustart                       den Server neu starten
# Diese reicht es unverändert an /usr/local/sbin/maschinist-pflegen weiter, das als root läuft und sie selbst noch
# einmal prüft.
#
# Die Ausgabe sind Abschnitte in eckigen Klammern mit Zeilen der Form name=wert.
# Teil von Maschinist, freie Software unter der GPL-3.0.

VERSION=10
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
PFLEGEN=/usr/local/sbin/maschinist-pflegen

LISTE=/etc/maschinist/dienste        # die Dienste, die der Administrator dieses Servers für Maschinist freigibt: je Zeile einer
DATEIEN=/etc/maschinist/dateien      # die Dateien, die Maschinist lesen und schreiben darf: je Zeile ein ganzer Pfad
AKTIONEN=/etc/maschinist/aktionen    # die Aktionen, die Maschinist auslösen darf: je Zeile ein Name und der Befehl dazu

deny() {
    echo "maschinist-lesen: Dieser Auftrag ist nicht erlaubt." >&2
    exit 64
}

# Der Name eines Dienstes: Buchstaben, Ziffern und @ _ . : - (beginnt nicht damit), endet auf .service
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

# Was ssh verlangt, gilt – in Wörter geteilt, ohne dass die Shell darin etwas auflöst.
set -f
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
    # shellcheck disable=SC2086
    set -- $SSH_ORIGINAL_COMMAND
fi
[ "$#" -gt 0 ] || set -- lesen
verb=$1
arg=${2:-}
pflegen=
case "$#:$verb:$arg" in
    1:lesen:|1:updates:|1:freigaben:) ;;
    1:listen:|1:neustart:) pflegen=1 ;;
    2:einspielen:alles|2:einspielen:sicherheit|2:einspielen:voll|2:einspielen:aufraeumen) pflegen=1 ;;
    2:sperren:*|2:entsperren:*)       # der Name eines Pakets: Kleinbuchstaben, Ziffern und + . : - (beginnt nicht damit)
        case "$arg" in ''|[!a-z0-9]*|*[!a-z0-9+.:-]*) deny ;; esac
        [ "${#arg}" -le 100 ] || deny
        pflegen=1 ;;
    2:dienst:*)
        dienstname "$arg" || deny
        pflegen=1 ;;
    *:dienste:*)                        # ein bis zwanzig Dienste; gelesen wird nur
        [ "$#" -ge 2 ] && [ "$#" -le 21 ] || deny
        erstes=1
        for wort in "$@"; do
            if [ -n "$erstes" ]; then erstes=; continue; fi
            dienstname "$wort" || deny
        done ;;
    3:app:start|3:app:stop|3:app:restart|3:app:reload)
        dienstname "$3" || deny
        pflegen=1 ;;
    2:protokoll:*)
        dienstname "$arg" || deny
        pflegen=1 ;;
    3:protokoll:*)
        dienstname "$arg" || deny
        case "$3" in ''|*[!0-9]*) deny ;; esac
        [ "${#3}" -le 4 ] || deny
        pflegen=1 ;;
    2:stand:*)
        case "$arg" in ''|*[!0-9]*) deny ;; esac
        [ "${#arg}" -le 12 ] || deny
        pflegen=1 ;;
    3:datei:lesen)
        dateiname "$3" || deny
        pflegen=1 ;;
    4:datei:schreiben)
        dateiname "$3" || deny
        case "$4" in *[!0-9a-f]*) deny ;; esac
        [ "${#4}" -eq 64 ] || deny
        pflegen=1 ;;
    2:aktion:*|2:starten:*)
        aktionsname "$arg" || deny
        pflegen=1 ;;
    3:verlauf:*)
        aktionsname "$arg" || deny
        case "$3" in ''|*[!0-9]*) deny ;; esac
        [ "${#3}" -le 12 ] || deny
        pflegen=1 ;;
    *) deny ;;
esac
# Ist das Einspielen freigegeben? Das Programm dafür richtet der Administrator des Servers ein. Ob auch die sudo-Regel
# dazu besteht, zeigt sich erst beim Aufruf: Die Regeln von sudo kann ein gewöhnlicher Benutzer nicht einsehen, und
# danach zu fragen, hinterliesse bei jeder Lesung einen Eintrag im Protokoll des Servers.
# Steht da, welche Fassung des Programms es ist (lesbar ist es seit seiner zweiten Fassung), nennt die Lesung sie.
freigegeben=0
if [ -e "$PFLEGEN" ] && command -v sudo >/dev/null 2>&1; then
    freigegeben=$(sed -n 's/^VERSION=\([0-9][0-9]*\)$/\1/p' "$PFLEGEN" 2>/dev/null | head -n 1)
    freigegeben=${freigegeben:-1}
fi

if [ -n "$pflegen" ]; then
    if [ "$freigegeben" = 0 ]; then
        echo "maschinist-lesen: Das Einspielen ist auf diesem Server nicht freigegeben." >&2
        exit 65
    fi
    echo "maschinist-lesen $VERSION $verb"
    exec sudo -n "$PFLEGEN" "$@"
fi
echo "maschinist-lesen $VERSION $verb"

if [ "$verb" = "lesen" ]; then
    echo "[os]"
    if [ -r /etc/os-release ]; then
        ( . /etc/os-release; echo "name=${PRETTY_NAME:-${NAME:-}}"; echo "id=${ID:-}" )
    fi
    echo "kernel=$(uname -r)"
    echo "arch=$(uname -m)"
    echo "hostname=$(hostname 2>/dev/null)"
    if [ -r /proc/uptime ]; then read -r up _ < /proc/uptime; echo "uptime=${up%%.*}"; fi
    echo "cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
    if [ -e /run/reboot-required ] || [ -e /var/run/reboot-required ]; then echo "reboot=1"; else echo "reboot=0"; fi
    echo "pflegen=$freigegeben"

    echo "[load]"
    if [ -r /proc/loadavg ]; then read -r one five fifteen _ < /proc/loadavg; echo "1=$one"; echo "5=$five"; echo "15=$fifteen"; fi

    # Auslastung des Prozessors: zwei Blicke im Abstand einer Sekunde, in Tausendsteln
    echo "[cpu]"
    if [ -r /proc/stat ]; then
        read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
        sleep 1
        read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
        total=$(( (u2 + n2 + s2 + i2 + w2 + q2 + sq2 + st2) - (u1 + n1 + s1 + i1 + w1 + q1 + sq1 + st1) ))
        idle=$(( (i2 + w2) - (i1 + w1) ))
        if [ "$total" -gt 0 ]; then echo "busy=$(( 1000 * (total - idle) / total ))"; fi
    fi

    echo "[mem]"
    if [ -r /proc/meminfo ]; then
        awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/ { sub(":", "", $1); print $1 "=" $2 }' /proc/meminfo
    fi

    # Platten: Gerät, Art, Grösse, belegt, frei (in KiB), Einhängepunkt – ohne flüchtige und eingeblendete Dateisysteme
    # und ohne solche, die keine Platte sind (fuse: etwa die Verwaltung von Proxmox unter /etc/pve)
    echo "[disk]"
    df -PkT -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x fuse -x fuse.lxcfs 2>/dev/null |
        awk 'NR > 1 { mount = $7; for (i = 8; i <= NF; i++) mount = mount " " $i; print $1 "|" $2 "|" $3 "|" $4 "|" $5 "|" mount }'
    # ZFS: Wie voll ein Pool ist, zeigt df nicht – jedes Dateisystem darin nennt nur seinen eigenen Teil. Darum die Pools
    # selbst, mit der Art «zpool» und ihrem Namen an der Stelle des Einhängepunkts.
    if command -v zpool >/dev/null 2>&1; then
        zpool list -Hp -o name,size,allocated,free 2>/dev/null |
            awk -F '\t' 'NF == 4 { printf "%s|zpool|%.0f|%.0f|%.0f|%s\n", $1, $2 / 1024, $3 / 1024, $4 / 1024, $1 }'
    fi

    echo "[failed]"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk 'NF { print $1 }' | head -n 50
    fi
fi

if [ "$verb" = "dienste" ]; then
    shift
    for unit in "$@"; do
        echo "[dienst $unit]"
        if [ -r "$LISTE" ] && grep -qxF -- "$unit" "$LISTE"; then echo "frei=1"; else echo "frei=0"; fi
        systemctl show "$unit" --timestamp=unix \
            -p LoadState,ActiveState,SubState,Result,MainPID,MemoryCurrent,CPUUsageNSec,NRestarts,ActiveEnterTimestamp,UnitFileState,CanReload,Description 2>/dev/null ||
            systemctl show "$unit" -p LoadState,ActiveState,SubState,Result,MainPID,MemoryCurrent,CPUUsageNSec,NRestarts,UnitFileState,CanReload,Description 2>/dev/null
    done
fi

# Was der Server für Maschinist freigegeben hat. Eine Liste, die nicht root gehört oder die andere ändern können,
# zählt nicht – so hält es auch das Programm, das danach handelt. Die Befehle der Aktionen stehen dabei, damit in
# Maschinist zu sehen ist, was ein Knopf auslöst; ändern lassen sie sich nur hier auf dem Server.
if [ "$verb" = "freigaben" ]; then
    echo "[listen]"
    for name in dateien aktionen; do
        liste=/etc/maschinist/$name
        if [ ! -e "$liste" ]; then echo "$name=fehlt"
        elif sicher "$liste" && [ -r "$liste" ]; then echo "$name=ok"
        else echo "$name=unsicher"; fi
    done
    echo "[dateien]"
    if sicher "$DATEIEN" && [ -r "$DATEIEN" ]; then
        while IFS= read -r zeile || [ -n "$zeile" ]; do
            if dateiname "$zeile"; then echo "$zeile"; fi
        done < "$DATEIEN" | head -n 200
    fi
    echo "[aktionen]"
    if sicher "$AKTIONEN" && [ -r "$AKTIONEN" ]; then
        awk '$1 ~ /^[a-z][a-z0-9_-]*$/ && length($1) <= 32 && NF >= 2 { name = $1; sub(/^[ \t]*[^ \t]+[ \t]+/, ""); print name "=" $0 }' "$AKTIONEN" | head -n 100
    fi
fi

if [ "$verb" = "updates" ]; then
    echo "[updates]"
    if command -v apt >/dev/null 2>&1; then
        echo "manager=apt"
        stamp=/var/lib/apt/periodic/update-success-stamp
        [ -e "$stamp" ] || stamp=/var/lib/apt/lists
        echo "lists=$(stat -c %Y "$stamp" 2>/dev/null)"
        echo "[packages]"
        apt list --upgradable 2>/dev/null | awk 'NR > 1 && NF' | head -n 500
        # Was hielte apt zurück? Nur durchgerechnet (-s), geändert wird nichts.
        echo "[kept]"
        apt-get -s upgrade --with-new-pkgs 2>/dev/null |
            awk '/^The following packages have been kept back:/ { on = 1; next } on && /^  / { for (i = 1; i <= NF; i++) print $i; next } { on = 0 }' | head -n 500
        # Pakete, die der Administrator von Updates ausgenommen hat
        echo "[held]"
        apt-mark showhold 2>/dev/null | head -n 500
        # Pakete, die als Abhängigkeit kamen und die niemand mehr braucht – was «autoremove» entfernte (durchgerechnet)
        echo "[unused]"
        apt-get -s autoremove 2>/dev/null | awk '$1 == "Remv" { print $2 }' | head -n 500
    else
        echo "manager="
    fi
fi
echo "[ende]"
