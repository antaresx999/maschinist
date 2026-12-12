#!/usr/bin/env python3
"""Nachgestelltes «ipmitool» für die Tests: antwortet wie ein BMC, mit erfundenen Werten.

Die Ausgaben folgen dem Aufbau, den ipmitool 1.8 bei Servern mit BMC zeigt; alle Werte, Namen und Seriennummern
sind erfunden. Stellschrauben über die Umgebung:
  FAKE_IPMI_FAIL=<Unterbefehl>   lässt diesen Aufruf scheitern (etwa «sensor» oder «dcmi»)
  FAKE_IPMI_DOWN=1               der BMC antwortet gar nicht
  FAKE_IPMI_HOT=1                eine Temperatur ist kritisch, ein Lüfter steht
  FAKE_IPMI_OFF=1                der Server ist ausgeschaltet
  FAKE_IPMI_PSU=1                ein Netzteil ist ausgefallen
  FAKE_IPMI_LOG=<Datei>          schreibt jeden Aufruf (ohne Passwort) in diese Datei
"""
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
Power Restore Policy : always-off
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
Manufacturer ID           : 10876
Manufacturer Name         : Supermicro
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

DCMI = """
    Instantaneous power reading:                   {watts} Watts
    Minimum during sampling period:                 61 Watts
    Maximum during sampling period:                244 Watts
    Average power reading over sample period:      118 Watts
    IPMI timestamp:                           Sat Dec 12 17:00:00 2026
    Sampling period:                          01000000 Seconds.
    Power reading state is:                   activated
"""

SEL = """   1 | 11/03/2026 | 04:12:09 | Power Supply #0xc8 | Failure detected | Asserted
   2 | 11/03/2026 | 04:15:40 CET | Power Supply #0xc8 | Failure detected | Deasserted
   3 | Pre-Init  |0000000041| Physical Security #0xaa | General Chassis intrusion | Asserted
  1a | 12/01/2026 | 23:59:59 | Memory #0xff | Correctable ECC | Asserted
"""


def fail(text, code=1):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def main():
    args = sys.argv[1:]
    if args == ["-V"]:
        print("ipmitool version 1.8.19 (nachgestellt)")
        return
    options, rest = {}, []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-E":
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
    if os.environ.get("FAKE_IPMI_DOWN") or options.get("-H", "").startswith("192.0.2.9"):
        fail("Error: Unable to establish IPMI v2 / RMCP+ session")
    if os.environ.get("IPMI_PASSWORD") != PASSWORD:
        fail("Error: Unable to establish IPMI v2 / RMCP+ session\nRAKP 2 HMAC is invalid")
    if options.get("-L") == "ADMINISTRATOR":
        fail("Error: Unable to establish IPMI v2 / RMCP+ session\nSet Session Privilege Level to ADMINISTRATOR failed")
    command = rest[0] if rest else ""
    if os.environ.get("FAKE_IPMI_FAIL") == command:
        fail("Invalid command" if command == "dcmi" else "Get Device ID command failed")
    hot, off = bool(os.environ.get("FAKE_IPMI_HOT")), bool(os.environ.get("FAKE_IPMI_OFF"))
    if rest == ["sensor"]:
        if off:
            sys.stdout.write(SENSORS.format(cpu="na    ", cpu_state="na", fan="na      ", fan_state="na"))
        else:
            sys.stdout.write(SENSORS.format(cpu="96.000" if hot else "39.000", cpu_state="cr" if hot else "ok",
                                            fan="0.000   " if hot else "2900.000", fan_state="nr" if hot else "ok"))
    elif rest == ["chassis", "status"]:
        sys.stdout.write(CHASSIS.format(power="off" if off else "on", fan_fault="true" if hot else "false"))
    elif rest == ["mc", "info"]:
        sys.stdout.write(MC)
    elif rest == ["fru", "print", "0"]:
        sys.stdout.write(FRU)
    elif rest == ["dcmi", "power", "reading"]:
        sys.stdout.write(DCMI.format(watts=7 if off else 131))
    elif rest == ["sdr", "type", "Power Supply"]:
        broken = os.environ.get("FAKE_IPMI_PSU")
        sys.stdout.write("PS1 Status       | C4h | ok  | 10.1 | Presence detected\n"
                         "PS2 Status       | C5h | ok  | 10.2 | Presence detected{}\n".format(", Failure detected" if broken else ""))
    elif rest == ["sel", "elist"]:
        sys.stdout.write(SEL)
    else:
        fail("Invalid command: " + " ".join(rest))


main()
