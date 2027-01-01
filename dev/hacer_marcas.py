"""Rehace marcas.txt con la lista pública de fabricantes de Wireshark.

    python dev/hacer_marcas.py manuf

El archivo «manuf» se baja de https://www.wireshark.org/download/automated/data/manuf
(solo cambia una vez por semana). Aquí se queda lo que suele haber en una casa.
"""

import re
import sys
import time
from pathlib import Path

MARCAS = [
    ("Apple", r"^Apple\b"), ("Samsung", r"^Samsung"), ("Xiaomi", r"Xiaomi"), ("Huawei", r"^Huawei"),
    ("Honor", r"^Honor Device"), ("OPPO", r"\bOppo\b"), ("vivo", r"^vivo Mobile"), ("realme", r"^Realme"),
    ("OnePlus", r"^OnePlus"), ("Motorola", r"^Motorola Mobility"), ("Google", r"^Google"),
    ("Nokia", r"^HMD Global"), ("TCL", r"^TCT mobile|^TCL\b|Shenzhen TCL"), ("Tecno", r"^Tecno Mobile"),
    ("Infinix", r"^Infinix"), ("Fairphone", r"^Fairphone"), ("Nothing", r"^Nothing Technology"),
    ("Intel", r"^Intel\b"), ("Dell", r"^Dell\b"), ("HP", r"^Hewlett|^HP Inc"), ("Lenovo", r"^Lenovo|^LCFC"),
    ("ASUS", r"^ASUSTek"), ("Acer", r"^Acer\b"), ("MSI", r"^Micro-Star"), ("Gigabyte", r"^Giga-Byte"),
    ("ASRock", r"^ASRock"), ("Microsoft", r"^Microsoft"), ("Realtek", r"^Realtek"), ("AzureWave", r"^AzureWave"),
    ("Liteon", r"^Liteon|^Lite-On"), ("Foxconn", r"^Hon Hai|^Cloud Network Technology"),
    ("TP-Link", r"^TP-Link"), ("D-Link", r"^D-Link"), ("Netgear", r"^Netgear"), ("Zyxel", r"^Zyxel"),
    ("Ubiquiti", r"^Ubiquiti"), ("MikroTik", r"^Routerboard|^Mikrotik"), ("AVM FRITZ!", r"^AVM\b"),
    ("Linksys", r"Linksys"), ("Cisco", r"^Cisco"), ("eero", r"^eero"), ("Tenda", r"^Tenda"),
    ("Mercusys", r"^Mercusys"), ("ZTE", r"^zte\b"), ("Sagemcom", r"^Sagemcom"), ("Askey", r"^Askey"),
    ("MitraStar", r"^MitraStar"), ("Arcadyan", r"^Arcadyan"), ("Technicolor", r"^Vantiva|^Technicolor"),
    ("CommScope", r"^Commscope|^Arris"), ("FiberHome", r"^Fiberhome"), ("Comtrend", r"^Comtrend"),
    ("Hitron", r"^Hitron"), ("Sercomm", r"^Sercomm"), ("DrayTek", r"^DrayTek"),
    ("Sony", r"^Sony (?!Interactive)"), ("PlayStation", r"^Sony Interactive"), ("Nintendo", r"^Nintendo"),
    ("LG", r"^LG (Electronics|Innotek)"), ("Hisense", r"Hisense"), ("Skyworth", r"Skyworth"),
    ("Philips", r"^Philips(?! Lighting)|^TP Vision"), ("Panasonic", r"^Panasonic"), ("Sharp", r"^Sharp"),
    ("Vestel", r"^Vestel"), ("Roku", r"^Roku"), ("Amazon", r"^Amazon Tech"), ("Sonos", r"^Sonos"),
    ("Bose", r"^Bose"), ("Harman", r"^Harman"), ("Philips Hue", r"^Philips Lighting|^Signify"),
    ("Espressif", r"^Espressif"), ("Tuya", r"^Tuya"), ("Shelly", r"^Shelly|^Allterco"), ("IKEA", r"^IKEA"),
    ("Netatmo", r"^Netatmo"), ("iRobot", r"^iRobot"), ("Roborock", r"Roborock"), ("Dyson", r"^Dyson"),
    ("Ring", r"^Ring LLC"), ("Hikvision", r"Hikvision"), ("Dahua", r"Dahua"), ("EZVIZ", r"Ezviz"),
    ("Reolink", r"^Reolink"), ("Axis", r"^Axis Comm"), ("Epson", r"^Seiko Epson"), ("Canon", r"^Canon Inc"),
    ("Brother", r"^Brother"), ("Kyocera", r"^Kyocera (Display|Document)"), ("Lexmark", r"^Lexmark"),
    ("Ricoh", r"^Ricoh"), ("Xerox", r"^Xerox"), ("Synology", r"^Synology"), ("QNAP", r"^QNAP"),
    ("Western Digital", r"^Western Digital"), ("Raspberry Pi", r"^Raspberry Pi"), ("Arduino", r"^Arduino"),
    ("VMware", r"^VMware"), ("VirtualBox", r"^PCS Systemtechnik"), ("Xen", r"^Xensource"),
    ("Parallels", r"^Parallels"), ("Garmin", r"^Garmin"), ("Valve", r"^Valve"),
]


def main() -> None:
    reglas = [(nombre, re.compile(rx, re.I)) for nombre, rx in MARCAS]
    salida = {nombre: [] for nombre, _ in MARCAS}
    for linea in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
        trozos = [t.strip() for t in linea.split("\t")]
        if len(trozos) < 3 or not re.fullmatch(r"(?:[0-9A-F]{2}:){2}[0-9A-F]{2}", trozos[0]):
            continue
        for nombre, rx in reglas:
            if rx.search(trozos[2]):
                salida[nombre].append(trozos[0].replace(":", ""))
                break
    destino = Path(__file__).resolve().parents[1] / "marcas.txt"
    cabeza = ["# De qué marca es cada aparato: los seis primeros dígitos de su dirección MAC.",
              "# Sacado de la lista de fabricantes que publica Wireshark (wireshark.org), "
              + time.strftime("%Y-%m-%d") + ".", "# Para rehacerlo: python dev/hacer_marcas.py manuf"]
    cuerpo = [f"{nombre}={' '.join(sorted(pre))}" for nombre, pre in salida.items() if pre]
    destino.write_text("\n".join(cabeza + cuerpo) + "\n", encoding="utf-8", newline="\n")
    print(destino, sum(len(p) for p in salida.values()), "prefijos;", "sin nada:", [n for n, p in salida.items() if not p])


if __name__ == "__main__":
    main()
