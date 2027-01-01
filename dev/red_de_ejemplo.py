"""La red inventada de la demo, pasada por el código de verdad.

    python dev/red_de_ejemplo.py

Los aparatos son inventados, pero sus nombres, riesgos y consejos salen de netspectre.py:
así la demo y la guía nunca dicen algo distinto al programa. Escribe el resultado dentro
de index.html y guide.html.
"""

import contextlib
import html
import io
import json
import os
import re
import sys
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))

import netspectre as ns  # noqa: E402
import panel  # noqa: E402

RED, ROUTER, YO = "192.168.1.0/24", "192.168.1.1", "192.168.1.20"
SSH = "SSH-2.0-OpenSSH_9.2p1"


def web(servicio, titulo, esquema="http"):
    return {"scheme": esquema, "status_code": 200, "service": servicio, "title": titulo}


# (ip, nombre en la red, mac, marca, {puerto: lo que contesta o qué web es})
APARATOS = [
    (ROUTER, "", "50:C7:BF:10:20:30", "TP-Link", {53: "", 80: web("TP-Link httpd", "Router Login"), 443: ""}),
    (YO, "DESKTOP-SALON", "", "", {135: "", 445: ""}),
    ("192.168.1.34", "iPhone", "D2:8A:11:3C:77:05", "", {62078: ""}),
    ("192.168.1.42", "tele-salon.lan", "A8:23:FE:12:45:90", "LG", {8009: "", 3000: ""}),
    ("192.168.1.50", "", "64:EB:8C:55:21:0A", "Epson", {80: web("Epson", "EpsonNet"), 631: "", 9100: ""}),
    ("192.168.1.77", "raspberrypi.local", "DC:A6:32:0C:14:E2", "Raspberry Pi",
     {22: SSH, 80: web("nginx", "Pi-hole"), 6379: ""}),
    ("192.168.1.96", "nas.local", "00:11:32:7D:90:1B", "Synology",
     {22: SSH, 139: "", 445: "", 443: "", 5000: web("Synology DSM", "DiskStation")}),
    ("192.168.1.120", "", "EC:71:DB:31:08:4F", "Reolink", {554: "", 80: web("nginx", "Reolink")}),
    ("192.168.1.143", "", "24:0A:C4:6E:02:9D", "Espressif", {}),
    ("192.168.1.188", "", "7A:31:0E:B9:42:6C", "", {}),
]


def puertos_de(puertos):
    """Lo que contesta cada puerto, como lo guarda un escaneo de verdad."""
    abiertos = []
    for p, respuesta in puertos.items():
        riesgo = ns.RISK_PORTS.get(p)
        abiertos.append(ns.PortResult(p, "open", ns.SERVICE_HINTS.get(p, "unknown"),
                                      respuesta if isinstance(respuesta, str) else "",
                                      riesgo[1] if riesgo else "", riesgo[0] if riesgo else ""))
    return abiertos


def huellas_de(ip, puertos):
    return {f"{ip}:{p}": v for p, v in puertos.items() if isinstance(v, dict)}


# --- la demo: index.html ----------------------------------------------------

def demo() -> dict:
    equipos = []
    for ip, nombre, mac, marca, puertos in APARATOS:
        host = ns.HostRecord(ip, nombre, mac, marca, True)
        abiertos = [("tcp", p) for p in puertos_de(puertos)]
        equipos.append(panel.describe_host(host, abiertos, YO, ROUTER, huellas_de(ip, puertos)))
    return {"red": RED, "version": ns.__version__, "equipos": equipos}


def meter(pagina: str) -> str:
    datos = json.dumps(demo(), ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return re.sub(r"/\*DEMO\*/.*?/\*FIN DEMO\*/", lambda _: f"/*DEMO*/{datos}/*FIN DEMO*/", pagina, flags=re.S)


# --- la guía: guide.html ----------------------------------------------------

# lo que no cabe en la ayuda de la consola; lo demás sale de ella
MAS = {
    "todo": "Es lo único que necesitas la primera vez: hace hosts, ports, fingerprint y risks seguidos.",
    "hosts": "Con «hosts 192.168.1.0/24» miras otra red, y pasa a ser la de los demás comandos.",
    "ports": "Mira los 100 puertos más habituales. Con «ports 192.168.1.1 all» los mira todos en un solo aparato.",
    "udp": "Aquí están el DNS, la hora o el SNMP. Solo cuenta un puerto como abierto si contesta.",
    "fingerprint": "El tanto por ciento es lo seguro que está. Necesita aiohttp: pip install aiohttp",
    "risks": "Con «risks high» salen solo los peligros.",
    "osint": "No escanea nada: enseña lo que tu ordenador ya sabe.",
    "set": "Por ejemplo, «set port_range 22,80,443». Escribe «set» a secas para ver todos.",
    "profile": "«profile save casa» guarda los ajustes y «profile load casa» los recupera.",
    "save": "El final del nombre decide el formato: «save informe.md» para leer, .csv para Excel o .json con todo.",
    "history": "Con las flechas del teclado vuelves a lo que ya has escrito.",
}
CON_SALIDA = ("hosts", "ports", "risks", "status")
COLOR = {"1": "n", "31": "r", "91": "r", "32": "v", "92": "v", "33": "a", "93": "a", "36": "c", "96": "c",
         "37": "b", "90": "g"}


def sesion():
    """Una sesión de consola como si acabara de mirar la red inventada."""
    s = ns.Session(ns.Ansi(True), True, False)
    s.me, s.gateway, s.target, s.last_elapsed = YO, ROUTER, RED, 4
    s.last_hosts = [ns.HostRecord(ip, nombre, mac, marca, True) for ip, nombre, mac, marca, _ in APARATOS]
    for ip, _, _, _, puertos in APARATOS:
        s.last_results[ip] = puertos_de(puertos)
        s.last_fingerprints.update(huellas_de(ip, puertos))
    return s


def a_html(texto: str) -> str:
    """Los colores de la consola, en <b class>."""
    fuera, abierto = [], False
    for i, trozo in enumerate(re.split(r"\033\[([0-9;]*)m", texto)):
        if i % 2 == 0:
            fuera.append(html.escape(trozo, quote=False))
            continue
        if trozo == "1":            # la negrita va siempre pegada a un color
            continue
        fuera.append("</b>" if abierto else "")
        abierto = trozo in COLOR
        fuera.append(f'<b class="{COLOR[trozo]}">' if abierto else "")
    return "".join(fuera) + ("</b>" if abierto else "")


def salida(nombre: str, ancho: int) -> str:
    """Lo que escribe un comando de verdad en una ventana de ese ancho."""
    s, pantalla = sesion(), io.StringIO()
    with mock.patch.object(ns, "scan_hosts", lambda s, t: s.last_hosts), \
            mock.patch.object(ns, "scan_ports", lambda s, t, p: s.last_results), \
            mock.patch.object(ns.shutil, "get_terminal_size", lambda *_: os.terminal_size((ancho, 24))), \
            mock.patch.object(s, "uptime", lambda: "00:02:10"), contextlib.redirect_stdout(pantalla):
        ns.COMMANDS[nombre].run(s, [])
    lineas = [linea.rstrip() for linea in pantalla.getvalue().strip("\n").split("\n")]
    return a_html("\n".join([s.prompt() + nombre, "", *lineas]))


def pantallas(nombre: str) -> str:
    return (f'<pre class="ancha">{salida(nombre, 79)}</pre>'
            f'<pre class="estrecha">{salida(nombre, 41)}</pre>')


def guia() -> str:
    trozos = []
    for grupo, titulo in ns.GROUP_TITLES.items():
        trozos.append(f'<section aria-labelledby="g-{grupo}"><h2 id="g-{grupo}">{titulo}</h2>')
        for cmd in ns._UNIQUE:
            if cmd.group != grupo:
                continue
            e = html.escape
            cuerpo = f"<p>{e(MAS[cmd.name])}</p>" if cmd.name in MAS else ""
            cuerpo += f"<p>Se escribe <code>{e(cmd.usage)}</code></p>"
            if cmd.aliases:
                cuerpo += "<p>También vale " + ", ".join(f"<code>{e(x)}</code>" for x in cmd.aliases) + "</p>"
            if cmd.name in CON_SALIDA:
                cuerpo += pantallas(cmd.name)
            trozos.append(f'<details class="comando" id="cmd-{cmd.name}"><summary><b>{cmd.name}</b>'
                          f"<span>{e(cmd.help_text)}</span></summary><div>{cuerpo}</div></details>")
        trozos.append("</section>")
    return "\n".join(trozos)


def meter_guia(pagina: str) -> str:
    return re.sub(r"<!--COMANDOS-->.*?<!--FIN COMANDOS-->",
                  lambda _: f"<!--COMANDOS-->\n{guia()}\n<!--FIN COMANDOS-->", pagina, flags=re.S)


if __name__ == "__main__":
    for nombre, funcion in (("index.html", meter), ("guide.html", meter_guia)):
        pagina = RAIZ / nombre
        pagina.write_text(funcion(pagina.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        print(nombre, "al día")
