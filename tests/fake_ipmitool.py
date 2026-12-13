#!/usr/bin/env python3
"""Nachgestelltes «ipmitool» für die Tests: antwortet wie ein BMC, mit erfundenen Werten.

Die Ausgaben folgen dem Aufbau, den ipmitool 1.8 bei Servern mit BMC zeigt; alle Werte, Namen und Seriennummern
sind erfunden. Stellschrauben über die Umgebung:
  FAKE_IPMI_FAIL=<Unterbefehl>   lässt diesen Aufruf scheitern (etwa «sensor» oder «dcmi»)
  FAKE_IPMI_DOWN=1               der BMC antwortet gar nicht (mit FAKE_IPMI_SLOW=<Sekunden> erst nach einer Wartezeit)
  FAKE_IPMI_HOT=1                eine Temperatur ist kritisch, ein Lüfter steht
  FAKE_IPMI_OFF=1                der Server ist ausgeschaltet
  FAKE_IPMI_PSU=1                ein Netzteil ist ausgefallen
  FAKE_IPMI_VENDOR=<Name>        der BMC stammt von einem anderen Hersteller als Supermicro
  FAKE_IPMI_NOPOWER=1            das Netzteil misst die Stromaufnahme nicht
  FAKE_IPMI_LOG=<Datei>          schreibt jeden Aufruf (ohne Passwort) in diese Datei
  FAKE_IPMI_STATE=<Datei>        merkt sich darin, was geschaltet wurde (Strom, Startgerät, Lampe, belegte Konsole)
  FAKE_IPMI_SOL=off|busy         die Textkonsole ist am BMC ausgeschaltet oder von einer anderen Sitzung belegt

Die Textkonsole («sol activate») ist eine kleine erfundene Anmeldung: Sie gibt zurück, was getippt wird, und kennt
die Befehle «farbe» (bunte Ausgabe), «viel» (viele Zeilen) und «exit» (der BMC schliesst die Sitzung).
"""
import json
import os
import sys

PASSWORD = "bmc-Geheim 123!"

SENSORS = """CPU1 Temp        | {cpu}     | degrees C  | {cpu_state}    | 0.000     | 0.000     | 0.000     | 85.000    | 90.000    | 95.000
CPU2 Temp        | 41.000     | degrees C  | ok    | 0.000     | 0.000     | 0.000     | 85.000    | 90.000    | 95.000
PCH Temp         | 47.000     | degrees C  | ok    | -11.000   | -8.000    | -5.000    | 90.000    | 95.000    | 100.000
System Temp      | 28.000     | degrees C  | ok    | -9.000    | -7.000    | -5.000    | 80.000    | 85.000    | 90.000
P1-DIMMA1 Temp   | 34.000     | degrees C  | ok    | 1.000     | 2.000     | 4.000     | 80.000    | 85.000    | 90.000
P1-DIMMB1 Temp   | na         |            | na    | na        | na        | na        | na        | na        | na
FAN1             | 3100.000   | RPM        | ok    | 300.000   | 500.000   | 700.000   | 25300.000 | 25400.000 | 25500.000
FAN2             | {fan}   | RPM        | {fan_state}    | 300.000   | 500.000   | 700.000   | 25300.000 | 25400.000 | 25500.000
FAN3             | na         |            | na    | na        | na        | na        | na        | na        | na
12V              | 12.192     | Volts      | ok    | 10.144    | 10.272    | 10.784    | 12.960    | 13.280    | 13.408
5VCC             | 5.026      | Volts      | ok    | 4.246     | 4.298     | 4.480     | 5.390     | 5.546     | 5.598
VBAT             | 0x4        | discrete   | 0x0400| na        | na        | na        | na        | na        | na
Chassis Intru    | 0x0        | discrete   | 0x0000| na        | na        | na        | na        | na        | na
PS1 Status       | 0x1        | discrete   | 0x0100| na        | na        | na        | na        | na        | na
PS2 Status       | 0x1        | discrete   | 0x0100| na        | na        | na        | na        | na        | na
"""

CHASSIS = """System Power         : {power}
Power Overload       : false
Power Interlock      : inactive
Main Power Fault     : false
Power Control Fault  : false
Power Restore Policy : {policy}
Last Power Event     : command
Chassis Intrusion    : inactive
Front-Panel Lockout  : inactive
Drive Fault          : false
Cooling/Fan Fault    : {fan_fault}
"""

MC = """Device ID                 : 32
Device Revision           : 1
Firmware Revision         : 1.74
IPMI Version              : 2.0
Manufacturer ID           : {vendor_id}
Manufacturer Name         : {vendor}
Product ID                : 2404 (0x0964)
Product Name              : Unknown (0x964)
Device Available          : yes
"""

FRU = """ Chassis Type          : Rack Mount Chassis
 Chassis Part Number   : CSE-000MUSTER
 Chassis Serial        : C0000MUSTER001
 Board Mfg Date        : Mon Jan  1 01:00:00 2018
 Board Mfg             : Supermicro
 Board Product         : X00MUSTER-F
 Board Serial          : ZM00MUSTER0001
 Board Part Number     : X00MUSTER-F
 Product Manufacturer  : Supermicro
 Product Part Number   : SYS-0000M-MUSTER
 Product Serial        : S000000MUSTER01
"""

LAN = """Set in Progress         : Set Complete
IP Address Source       : DHCP Address
IP Address              : 192.0.2.21
Subnet Mask             : 255.255.255.0
MAC Address             : 02:00:5e:00:53:21
Default Gateway IP      : 192.0.2.1
802.1q VLAN ID          : Disabled
"""

DCMI = """
    Instantaneous power reading:                   {watts} Watts
    Minimum during sampling period:                 61 Watts
    Maximum during sampling period:                244 Watts
    Average power reading over sample period:      118 Watts
    IPMI timestamp:                           Sat Dec 12 17:00:00 2026
    Sampling period:                          01000000 Seconds.
    Power reading state is:                   activated
"""

# Aufbau wie bei ipmitool 1.8.19 (Datum MM/TT/JJ, Zeitzone hinter der Zeit); die erste Zeile im Aufbau älterer Fassungen
SEL = """   1 | 11/03/2026 | 04:12:09 | Power Supply #0xc8 | Failure detected | Asserted
   2 | 11/03/26 | 04:15:40 CET | Power Supply #0xc8 | Failure detected | Deasserted
   3 | Pre-Init  |0000000041| Physical Security #0xaa | General Chassis intrusion | Asserted
   4 | 11/20/26 | 08:30:00 CET | Unknown #0xff |  | Asserted
  1a | 12/01/26 | 23:59:59 CET | Memory #0xff | Correctable ECC | Asserted
"""

SDR = """CPU1 Temp        | 01h | ok  |  3.1 | 39 degrees C
P1-DIMMB1 Temp   | B1h | ns  | 32.1 | No Reading
FAN1             | 41h | ok  | 29.1 | 3100 RPM
FAN3             | 43h | ns  | 29.3 | No Reading
12V              | 30h | ok  |  7.32 | 12.19 Volts
VBAT             | 33h | ok  | 40.0 | Presence Detected
Chassis Intru    | AAh | ok  | 23.0 |
PS1 Status       | C4h | ok  | 10.1 | Presence detected
PS2 Status       | C5h | ok  | 10.2 | Presence detected{psu}
"""


def fail(text, code=1):
    sys.stderr.write(text + "\n")
    sys.exit(code)


SOL_INFO = """Set in progress                 : set-complete
Enabled                         : {enabled}
Force Encryption                : false
Force Authentication            : false
Privilege Level                 : OPERATOR
Character Accumulate Level (ms) : 50
Character Send Threshold        : 0
Retry Count                     : 7
Retry Interval (ms)             : 500
Volatile Bit Rate (kbps)        : 115.2
Non-Volatile Bit Rate (kbps)    : 115.2
Payload Channel                 : 1 (0x01)
Payload Port                    : 623
"""


def sol_console(escape):
    """Die nachgestellte Konsole: liest roh von der Eingabe, wie ipmitool es tut, und antwortet wie eine Anmeldung."""
    import termios
    import tty

    def out(text):
        os.write(1, text.encode("utf-8"))

    if os.isatty(0):
        saved = termios.tcgetattr(0)
        tty.setraw(0)
    else:
        saved = None
    try:
        out("[SOL Session operational.  Use ~? for help]\r\n")
        out("\r\n\x1b[1;32mNachgestellter Server\x1b[0m \u2013 serielle Konsole (ttyS1, 115200)\r\n\r\nbeispiel login: ")
        line = ""
        while True:
            data = os.read(0, 1024)
            if not data:
                return
            for char in data.decode("utf-8", "replace"):
                if escape and char == escape:
                    out("[FLUCHTZEICHEN]")      # darf nie ankommen: Maschinist nimmt es aus der Eingabe
                elif char in "\r\n":
                    word, line = line.strip(), ""
                    if word == "exit":
                        out("\r\n[SOL session closed by BMC]\r\n")
                        return
                    if word == "farbe":
                        out("\r\n\x1b[41;97m rot \x1b[42;30m gr\u00fcn \x1b[44;97m blau \x1b[0m \u250c\u2500\u2500\u2510")
                    elif word == "viel":
                        out("".join("\r\nZeile {:05d} {}".format(n, "x" * 60) for n in range(6000)))
                    elif word:
                        out("\r\n-sh: {}: nicht gefunden".format(word))
                    out("\r\n$ ")
                elif char == "\x7f":
                    if line:
                        line = line[:-1]
                        out("\b \b")
                else:
                    line += char
                    out(char)
    finally:
        if saved:
            termios.tcsetattr(0, termios.TCSANOW, saved)


def main():
    args = sys.argv[1:]
    if args == ["-V"]:
        print("ipmitool version 1.8.19 (nachgestellt)")
        return
    options, rest = {}, []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-E", "-v"):
            options[arg] = True
            index += 1
        elif arg.startswith("-") and not rest:
            options[arg] = args[index + 1]
            index += 2
        else:
            rest.append(arg)
            index += 1
    log = os.environ.get("FAKE_IPMI_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")
    if options.get("-I") != "lanplus" or "-E" not in options:
        fail("unbekannter Aufruf")
    # Wie das echte ipmitool: Ohne -v heisst es nur «keine Sitzung»; den Grund nennt erst die ausführliche Ausgabe.
    no_session, wordy = "Error: Unable to establish IPMI v2 / RMCP+ session", "-v" in options
    if os.environ.get("FAKE_IPMI_DOWN") or options.get("-H", "").startswith("192.0.2.9"):
        if os.environ.get("FAKE_IPMI_SLOW"):          # unter der Adresse antwortet niemand: ipmitool wartet lange
            import time
            time.sleep(float(os.environ["FAKE_IPMI_SLOW"]))
        fail(no_session)
    if options.get("-U") == "fremd":
        fail(("> RAKP 2 message indicates an error : unauthorized name\n" if wordy else "") + no_session)
    if os.environ.get("IPMI_PASSWORD") != PASSWORD:
        fail(("Using best available cipher suite 17\n> RAKP 2 HMAC is invalid\n" if wordy else "") + no_session)
    if options.get("-L") == "ADMINISTRATOR":
        fail(("> RAKP 2 message indicates an error : unauthorized role or privilege level requested\n" if wordy else "") + no_session)
    command = rest[0] if rest else ""
    if os.environ.get("FAKE_IPMI_FAIL") == command:
        fail("DCMI request failed because: Insufficient privilege level (d4)" if command == "dcmi" else "Get Device ID command failed")
    hot, off = bool(os.environ.get("FAKE_IPMI_HOT")), bool(os.environ.get("FAKE_IPMI_OFF"))
    # Was geschaltet wurde, merkt sich der nachgestellte BMC in einer Datei – wie ein echter über den Aufruf hinaus.
    memory = os.environ.get("FAKE_IPMI_STATE")
    state = {}
    if memory and os.path.exists(memory):
        with open(memory, encoding="utf-8") as fh:
            state = json.load(fh)
    off = state.get("power", "off" if off else "on") == "off"

    def remember(**changes):
        state.update(changes)
        if memory:
            with open(memory, "w", encoding="utf-8") as fh:
                json.dump(state, fh)

    if rest[:2] == ["sol", "info"]:
        print(SOL_INFO.format(enabled="false" if os.environ.get("FAKE_IPMI_SOL") == "off" else "true"), end="")
        return
    if rest == ["sol", "deactivate"]:
        if not state.get("sol"):
            fail("Info: SOL payload already de-activated")
        remember(sol=False)
        return
    if rest == ["sol", "activate"]:
        if state.get("sol") or os.environ.get("FAKE_IPMI_SOL") == "busy":
            fail("Info: SOL payload already active on another session")
        remember(sol=True)                                   # bleibt belegt, bis «sol deactivate» kommt – wie beim echten BMC
        sol_console(options.get("-e", ""))
        return
    if rest[:2] == ["chassis", "power"] and len(rest) == 3:
        words = {"on": "Up/On", "off": "Down/Off", "soft": "Soft", "reset": "Reset", "cycle": "Cycle"}
        if rest[2] not in words:
            fail("Invalid chassis power command: " + rest[2])
        if options.get("-L") == "USER":
            fail("Set Chassis Power Control to {} failed: Insufficient privilege level".format(words[rest[2]]))
        remember(power="off" if rest[2] in ("off", "soft") else "on")
        print("Chassis Power Control: " + words[rest[2]])
        return
    if rest[:2] == ["chassis", "policy"] and len(rest) == 3:
        remember(policy=rest[2])
        print("Set chassis power restore policy to " + rest[2])
        return
    if rest[:3] == ["raw", "0x30", "0x45"]:                  # Betriebsart der Lüfter, Eigenheit von Supermicro
        if os.environ.get("FAKE_IPMI_VENDOR"):
            fail("Unable to send RAW command (channel=0x0 netfn=0x30 lun=0x0 cmd=0x45 rsp=0xc1): Invalid command")
        if rest[3:] == ["0x00"]:
            print(" {:02x}".format(state.get("fan", 2)))
            return
        if rest[3:4] == ["0x01"] and len(rest) == 5:
            if options.get("-L") == "USER":
                fail("Unable to send RAW command (channel=0x0 netfn=0x30 lun=0x0 cmd=0x45 rsp=0xd4): Insufficient privilege level")
            remember(fan=int(rest[4], 16))
            return
    if rest == ["sel", "clear"]:
        remember(sel_cleared=True)
        print("Clearing SEL.  Please allow a few seconds to erase.")
        return
    if rest == ["lan", "print", "1"]:
        sys.stdout.write(LAN)
        return
    if rest[:2] == ["chassis", "bootdev"] and len(rest) in (3, 4):
        remember(boot=rest[2], efi=rest[3:] == ["options=efiboot"])
        print("Set Boot Device to " + rest[2])
        return
    if rest[:2] == ["chassis", "identify"] and len(rest) == 3:
        remember(led=rest[2] != "0")
        print("Chassis identify interval: " + ("off" if rest[2] == "0" else rest[2] + " seconds"))
        return
    if rest == ["sensor"]:
        if off:
            sys.stdout.write(SENSORS.format(cpu="na    ", cpu_state="na", fan="na      ", fan_state="na"))
        else:
            sys.stdout.write(SENSORS.format(cpu="96.000" if hot else "39.000", cpu_state="cr" if hot else "ok",
                                            fan="0.000   " if hot else "2900.000", fan_state="nr" if hot else "ok"))
    elif rest == ["chassis", "status"]:
        sys.stdout.write(CHASSIS.format(power="off" if off else "on", fan_fault="true" if hot else "false",
                                        policy=state.get("policy", "always-off")))
    elif rest == ["mc", "info"]:
        other = os.environ.get("FAKE_IPMI_VENDOR")           # ein anderer Hersteller als Supermicro
        sys.stdout.write(MC.format(vendor_id="343" if other else "10876", vendor=other or "Supermicro"))
    elif rest == ["fru", "print", "0"]:
        sys.stdout.write(FRU)
    elif rest == ["dcmi", "power", "reading"]:
        if os.environ.get("FAKE_IPMI_NOPOWER"):       # Netzteil ohne Messung: Antwort mit 0 Watt und «deactivated»
            sys.stdout.write(DCMI.format(watts=0).replace("61 Watts", "0 Watts").replace("244 Watts", "0 Watts")
                             .replace("118 Watts", "0 Watts").replace("activated", "deactivated"))
        else:
            sys.stdout.write(DCMI.format(watts=7 if off else 131))
    elif rest == ["sdr", "elist"]:
        sys.stdout.write(SDR.format(psu=", Failure detected" if os.environ.get("FAKE_IPMI_PSU") else ""))
    elif rest == ["sel", "elist"]:
        sys.stdout.write("SEL has no entries\n" if state.get("sel_cleared") else SEL)
    else:
        fail("Invalid command: " + " ".join(rest))


main()
