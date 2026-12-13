#!/bin/sh
# maschinist-lesen – das einzige Programm, das Maschinist auf diesem Server starten darf.
#
# Es gibt Kennzahlen des Servers aus und ändert nichts. Der Benutzer, mit dem sich Maschinist anmeldet, ist in seiner
# Datei authorized_keys fest an dieses Programm gebunden (command="/usr/local/bin/maschinist-lesen"); was Maschinist
# verlangt, steht in SSH_ORIGINAL_COMMAND und wird nur angenommen, wenn es hier in der Liste steht.
#
# Aufträge:
#   lesen     Betriebssystem, Last, Prozessor, Arbeitsspeicher, Platten, fehlgeschlagene Dienste (dauert gut eine Sekunde)
#   updates   ausstehende Updates nach den Paketlisten, die der Server schon hat (lädt nichts neu)
#
# Die Ausgabe sind Abschnitte in eckigen Klammern mit Zeilen der Form name=wert.
# Teil von Maschinist, freie Software unter der GPL-3.0.

VERSION=2
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

verb=${SSH_ORIGINAL_COMMAND:-${1:-lesen}}
case "$verb" in
    lesen|updates) ;;
    *) echo "maschinist-lesen: Dieser Auftrag ist nicht erlaubt." >&2; exit 64 ;;
esac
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

if [ "$verb" = "updates" ]; then
    echo "[updates]"
    if command -v apt >/dev/null 2>&1; then
        echo "manager=apt"
        stamp=/var/lib/apt/periodic/update-success-stamp
        [ -e "$stamp" ] || stamp=/var/lib/apt/lists
        echo "lists=$(stat -c %Y "$stamp" 2>/dev/null)"
        echo "[packages]"
        apt list --upgradable 2>/dev/null | awk 'NR > 1 && NF' | head -n 500
    else
        echo "manager="
    fi
fi
echo "[ende]"
