#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
NetSpectre: mira qué aparatos hay en tu red, qué tienen abierto y cómo cerrarlo.

Sin opciones abre un panel en el navegador (panel.py); con --console, la consola.
Software libre, tal cual y sin garantías. Úsalo solo en redes tuyas o con permiso.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures as cf
import csv
import difflib
import errno
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import textwrap
import threading
import time
from dataclasses import dataclass, field

__version__ = "3.3.0"

# ============================================================
#  ANSI visual layer
# ============================================================

_IS_WIN = platform.system() == "Windows"
if _IS_WIN:  # enable VT escape sequences on Windows 10+
    os.system("")  # noqa: S605 - side effect: enables ANSI on modern terminals


class Ansi:
    """Minimal ANSI profile with graceful degradation when colors are off."""

    def __init__(self, color: bool) -> None:
        self.ok = color
        self.quiet = False   # el panel escanea sin escribir en la ventana

    def __getattr__(self, name: str) -> str:
        return _ANSI[name] if self.ok else ""

    def strip(self, text: str) -> str:
        return _ANSI_RE.sub("", text)


_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "italic": "\033[3m",
    "underline": "\033[4m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
    "gray": "\033[90m",
    "bright_red": "\033[91m",
    "bright_green": "\033[92m",
    "bright_yellow": "\033[93m",
    "bright_blue": "\033[94m",
    "bright_magenta": "\033[95m",
    "bright_cyan": "\033[96m",
    # short aliases used across the UI layer (ansi.b_cyan, ansi.b_magenta, ...)
    "b_red": "\033[91m",
    "b_green": "\033[92m",
    "b_yellow": "\033[93m",
    "b_blue": "\033[94m",
    "b_magenta": "\033[95m",
    "b_cyan": "\033[96m",
}
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def vlen(text: str) -> int:
    """Visible length of a string, ignoring ANSI color codes."""
    return len(_ANSI_RE.sub("", text))


def pad(text: str, width: int) -> str:
    """Left-justify by *visible* width — ANSI-safe replacement for f'{x:<n}'."""
    return text + " " * max(0, width - vlen(text))


def c(ansi: Ansi, color: str, text: object) -> str:
    return (getattr(ansi, color) + str(text) + ansi.reset) if ansi.ok else str(text)


# El fantasma, en pixel art: cada letra de la consola son dos píxeles
GHOST = (
    "....WWWWWW....",
    "..WWWWWWWWWL..",
    ".WWWWWWWWWWLL.",
    ".WWkkWWWkkWLL.",
    "WWWkkWWWkkWWLL",
    "WWWWWWWWWWWWLL",
    "WWWWWWkWWWWWLL",
    "WWWWWWWWWWWWLL",
    "WWWWWWWWWWWLLL",
    "WWWWWWWWWWWLLL",
    "WW.WWW.WWWL.LL",
    "W...W...WL...L",
)
_GHOST_COLORS = {"W": 231, "L": 158, "k": 16}


def ghost_lines() -> list[str]:
    """El fantasma listo para imprimir, con colores de la paleta de 256."""
    lines = []
    for top, bottom in zip(GHOST[::2], GHOST[1::2]):
        line = ""
        for t, b in zip(top, bottom):
            fg, bg = _GHOST_COLORS.get(t), _GHOST_COLORS.get(b)
            if fg is None and bg is None:
                line += " "
            elif fg is None:
                line += f"\033[38;5;{bg}m▄\033[0m"
            else:
                line += f"\033[38;5;{fg}m" + (f"\033[48;5;{bg}m" if bg is not None else "") + "▀\033[0m"
        lines.append(line)
    return lines


def _fix_output_encoding() -> None:
    """Never let a tick or a box line crash the program.

    On Windows a pipe or a file gets the ANSI code page (cp1252), which has no
    "✓" or "─": the first one raised UnicodeEncodeError. Pipes and files switch
    to UTF-8; a terminal keeps its encoding and shows "?" for what it lacks.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            "✓─·…".encode(stream.encoding or "ascii")
        except (UnicodeEncodeError, LookupError):
            try:
                if stream.isatty():
                    stream.reconfigure(errors="replace")
                else:
                    stream.reconfigure(encoding="utf-8")
            except (AttributeError, ValueError, OSError):
                pass  # not a regular text stream (IDE, test capture): leave it


def draw_banner(ansi: Ansi) -> None:
    """El fantasma y el nombre. Sin colores, solo el nombre."""
    text = ["", f"{ansi.bold}NetSpectre{ansi.reset} {ansi.gray}{__version__}{ansi.reset}",
            f"{ansi.gray}Mira quién hay en tu red y qué tiene abierto.{ansi.reset}",
            f"{ansi.gray}Solo en redes tuyas o con permiso.{ansi.reset}", "", ""]
    try:
        "▀▄".encode(sys.stdout.encoding or "ascii")
        art = ghost_lines() if ansi.ok else []
    except (UnicodeEncodeError, LookupError):
        art = []
    print()
    if art:
        for left, right in zip(art, text):
            print(f"  {left}   {right}")
    else:
        for line in text[1:4]:
            print(f"  {line}")
    print()


def columns() -> int:
    """Lo ancha que es la ventana. En una estrecha (un móvil, media pantalla) las tablas se doblan."""
    return shutil.get_terminal_size((79, 24)).columns


NARROW = 72


def box_title(ansi: Ansi, text: str) -> None:
    print(f"\n  {ansi.bold}{text}{ansi.reset}\n  {ansi.gray}{'─' * max(10, min(74, columns() - 5))}{ansi.reset}")


def _say(ansi: Ansi, color: str, mark: str, msg: str) -> None:
    if not ansi.quiet:
        print(f"  {getattr(ansi, color)}{mark}{ansi.reset} {msg}")


def info(ansi: Ansi, msg: str) -> None:
    _say(ansi, "cyan", "·", msg)


def warn(ansi: Ansi, msg: str) -> None:
    _say(ansi, "yellow", "!", msg)


def error(ansi: Ansi, msg: str) -> None:
    _say(ansi, "red", "x", msg)


def ok(ansi: Ansi, msg: str) -> None:
    _say(ansi, "green", "✓", msg)


# ============================================================
#  Models / state
# ============================================================

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    593, 623, 631, 873, 990, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049,
    2082, 2083, 2375, 2376, 3000, 3268, 3306, 3389, 4443, 5000, 5060, 5432,
    5555, 5900, 5901, 5984, 6379, 6443, 6667, 8000, 8008, 8080, 8081, 8443,
    8888, 9000, 9200, 9418, 11211, 27017, 161, 179, 500, 4500, 1719, 5061, 5038,
    # estos ayudan a saber qué es cada aparato: cámara, domótica, Chromecast, impresora, Plex, iPhone
    554, 1883, 8009, 8123, 9100, 32400, 62078,
]

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    81: "http-alt", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 179: "bgp", 443: "https", 445: "microsoft-ds",
    500: "isakmp", 587: "submission", 623: "asf-rmcp", 631: "ipp", 1433: "ms-sql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3000: "http-dev", 3306: "mysql", 3389: "ms-wbt", 5000: "upnp", 5060: "sip",
    5061: "sips", 5432: "postgresql", 5555: "adb", 5900: "vnc", 5901: "vnc-1",
    6379: "redis", 6443: "k8s-api", 27017: "mongodb", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 9000: "cslistener", 9200: "elasticsearch", 11211: "memcached",
    465: "smtps", 554: "rtsp", 993: "imaps", 995: "pop3s", 1194: "openvpn", 1883: "mqtt",
    4443: "https-alt", 5984: "couchdb", 8008: "http-alt", 8009: "chromecast", 8081: "http-alt",
    8123: "home-assistant", 8888: "http-alt", 9100: "jetdirect", 9418: "git", 32400: "plex",
    62078: "iphone-sync",
}

BANNER_PORTS = {21, 22, 25, 79, 110, 143, 587, 5900}   # services that talk first
HTTP_PORTS = {80, 81, 631, 3000, 8000, 8008, 8080, 8081, 8888, 9000}  # plaintext only
TLS_PORTS = {443, 4443, 8443, 993, 995, 465}  # never send plaintext probes here

# Host discovery: a host is alive when it completes the handshake OR actively
# refuses (RST) on any of these ports — most devices answer on the first one.
# 445/3389 catch Windows boxes, 62078 iPhones/iPads (lockdown service).
PROBE_PORTS = (80, 443, 22, 445, 3389, 62078)
REFUSED_CODES = {errno.ECONNREFUSED, 10061}  # 10061 = WSAECONNREFUSED (Windows)

_WSA_IOCTL = None
if sys.platform == "win32":
    try:
        import ctypes

        class _InitialRto(ctypes.Structure):
            _fields_ = [("rtt", ctypes.c_ushort), ("max_syn_retransmissions", ctypes.c_ubyte)]

        _WSA_IOCTL = ctypes.WinDLL("ws2_32").WSAIoctl
        _WSA_IOCTL.argtypes = [
            ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_void_p,
        ]
    except (ImportError, OSError, AttributeError):
        _WSA_IOCTL = None


def _refuse_fast(sock: socket.socket, timeout: float) -> None:
    """Windows only: learn that a port is closed as soon as the RST arrives.

    Windows retries a refused connection for about two seconds before reporting
    it. With the default timeouts (0.5 s and 1 s) closed ports looked "filtered"
    and hosts without open ports looked down. Asking for no SYN retries fixes it.
    Longer timeouts already see the refusal and keep the retries. Best effort: if
    the option is missing (old Windows) everything works as before.
    """
    if _WSA_IOCTL is None or timeout > 2.5:
        return
    # rtt 0xFFFF = leave as is, 0xFE = TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS
    params, done = _InitialRto(0xFFFF, 0xFE), ctypes.c_ulong(0)
    _WSA_IOCTL(sock.fileno(), 0x98000011, ctypes.byref(params), ctypes.sizeof(params),  # SIO_TCP_INITIAL_RTO
               None, 0, ctypes.byref(done), None, None)

# ---------------------------------------------------------------------------
#  Catálogo de riesgos: servicios que conviene no dejar a la vista.
#    puerto -> (nivel, etiqueta, motivo)
#    nivel: "high"   — sin contraseña o sin cifrar de serie, o con ataques conocidos
#           "medium" — datos o paneles delicados: hay que mirar cómo está puesto
# ---------------------------------------------------------------------------
RISK_PORTS: dict[int, tuple[str, str, str]] = {
    # -- high --
    23:   ("high", "telnet", "Manda la contraseña sin cifrar: cualquiera en tu red puede leerla"),
    5555: ("high", "adb", "Muchas veces deja entrar en el aparato sin contraseña"),
    623:  ("high", "ipmi", "Se puede sacar la clave cifrada o probar la de fábrica"),
    6379: ("high", "redis", "Muchas veces está puesta sin contraseña"),
    11211:("high", "memcached", "No pide contraseña: cualquiera puede leer lo que guarda"),
    2375: ("high", "docker", "Sin cifrar y sin contraseña: quien entre manda en el equipo"),
    3389: ("high", "rdp", "Se pueden probar contraseñas, y sin actualizar tiene fallos graves"),
    5900: ("high", "vnc", "Suele ir sin cifrar y con contraseñas flojas"),
    5901: ("high", "vnc", "Suele ir sin cifrar y con contraseñas flojas"),
    445:  ("high", "smb", "Por aquí entró WannaCry en equipos sin actualizar"),
    27017:("high", "mongodb", "Muchas veces está puesta sin contraseña"),
    # -- medium --
    21:   ("medium", "ftp", "Manda la contraseña sin cifrar, y a veces deja entrar sin ella"),
    139:  ("medium", "netbios", "Enseña nombres de equipos, usuarios y carpetas"),
    161:  ("medium", "snmp", "Enseña la configuración del aparato si sigue con la clave de fábrica"),
    1433: ("medium", "mssql", "Está abierta a toda la red"),
    3306: ("medium", "mysql", "Está abierta a toda la red"),
    5432: ("medium", "postgresql", "Está abierta a toda la red"),
    2049: ("medium", "nfs", "Puede que cualquiera las pueda abrir"),
    5000: ("medium", "upnp", "Mira si pide contraseña al entrar"),
    6443: ("medium", "k8s-api", "Comprueba que no acepte anónimos"),
    9200: ("medium", "elasticsearch", "En versiones antiguas viene sin contraseña"),
    1521: ("medium", "oracle", "Está abierta a toda la red"),
    5984: ("medium", "couchdb", "En versiones antiguas viene sin contraseña"),
    554:  ("medium", "rtsp", "El vídeo puede verse sin contraseña si no la has puesto"),
    1883: ("medium", "mqtt", "A veces va sin contraseña: se pueden leer y mandar órdenes a los aparatos"),
}


# ---------------------------------------------------------------------------
#  UDP scanning: state semantics follow nmap conventions
#    open           — the service answered our probe with a valid response
#    open|filtered  — no answer and no ICMP error (typical for quiet services)
#    closed         — an ICMP "port unreachable" came back from the target
#    filtered       — another ICMP error (host/net unreachable, admin block…)
# ---------------------------------------------------------------------------
TOP_UDP_PORTS = [
    53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 177, 500, 514, 520, 623,
    1194, 1900, 2049, 4500, 5060, 5353, 5355, 11211, 3702,
]

UDP_SERVICES = {
    53: "domain", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp",
    111: "rpcbind", 123: "ntp", 137: "netbios-ns", 138: "netbios-dgm",
    161: "snmp", 162: "snmptrap", 177: "xdmcp", 500: "isakmp", 514: "syslog",
    520: "rip", 623: "asf-rmcp", 1194: "openvpn", 1900: "ssdp", 2049: "nfs",
    4500: "ipsec-nat-t", 5060: "sip", 5353: "mdns", 5355: "llmnr",
    11211: "memcached", 3702: "ws-discovery",
}

UDP_RISK: dict[int, tuple[str, str, str]] = {
    # -- high --
    69:   ("high", "tftp", "No pide contraseña: se pueden bajar configuraciones"),
    623:  ("high", "ipmi", "Se puede sacar la clave cifrada o probar la de fábrica"),
    # -- medium --
    123:  ("medium", "ntp", "Mal configurado sirve para atacar a otros"),
    137:  ("medium", "netbios", "Enseña el nombre del equipo y de su grupo"),
    138:  ("medium", "netbios", "Enseña información del equipo"),
    161:  ("medium", "snmp", "Enseña la configuración del aparato si sigue con la clave de fábrica"),
    162:  ("medium", "snmp", "Revisa que la clave no sea la de fábrica"),
    514:  ("medium", "syslog", "Van sin cifrar: se pueden leer o falsear"),
    1900: ("medium", "ssdp", "En un router, deja que otros aparatos abran puertos"),
    2049: ("medium", "nfs", "Puede que cualquiera las pueda abrir"),
    5060: ("medium", "sip", "Se pueden probar usuarios y contraseñas"),
    11211:("medium", "memcached", "Abierta por UDP sirve para atacar a otros"),
}


# ---- protocol-aware payloads so real services actually answer -------------

def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _ber(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_oid(oid: str) -> bytes:
    nums = [int(x) for x in oid.split(".")]
    body = bytes([nums[0] * 40 + nums[1]])
    for n in nums[2:]:
        chunk = bytes([n & 0x7F])
        n >>= 7
        while n:
            chunk = bytes([(n & 0x7F) | 0x80]) + chunk
            n >>= 7
        body += chunk
    return _ber(0x06, body)


def _dns_query(name: str) -> bytes:
    """Minimal DNS/mDNS A-record query."""
    tid = os.urandom(2)
    header = tid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)  # RD=1, QD=1
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p) + b"\x00"
    return header + q + struct.pack("!HH", 1, 1)  # type A, class IN


def _ntp_request() -> bytes:
    return bytes([0x23]) + b"\x00" * 47  # LI=0, VN=4, Mode=3 (client)


def _nbt_ns_query() -> bytes:
    """NetBIOS Name Service node-status request for wildcard name '*' (RFC 1002)."""
    tid = os.urandom(2)
    header = tid + struct.pack("!HHHHH", 0x0000, 1, 0, 0, 0)
    q = b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 33, 1)  # NBSTAT, IN
    return header + q


def _snmp_v2c_get(community: str = "public", oid: str = "1.3.6.1.2.1.1.1.0") -> bytes:
    """SNMPv2c GET for sysDescr.0 — hand-rolled BER to stay stdlib-only."""
    varbind = _ber(0x30, _ber_oid(oid) + _ber(0x05, b""))
    varbinds = _ber(0x30, varbind)
    pdu = _ber(0xA0, _ber(0x02, b"\x01") + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + varbinds)
    return _ber(0x30, _ber(0x02, b"\x01") + _ber(0x04, community.encode()) + pdu)


def _ssdp_search() -> bytes:
    return (b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\n"
            b"Man: \"ssdp:discover\"\r\nMx: 1\r\nST: ssdp:all\r\n\r\n")


UDP_PAYLOAD_BUILDERS: dict[int, "callable[[], bytes]"] = {
    53: lambda: _dns_query("ns1.test"),
    123: _ntp_request,
    137: _nbt_ns_query,
    161: _snmp_v2c_get,
    5353: lambda: _dns_query("_services._dns-sd._udp.local"),
    1900: _ssdp_search,
}


def _classify_udp_response(port: int, data: bytes) -> str:
    """Human-readable description of a UDP service answer."""
    if not data:
        return "udp-response"
    try:
        if port in (53, 5353) and len(data) >= 12 and data[2] & 0x80:  # QR bit
            answers = struct.unpack("!H", data[6:8])[0]
            label = "mdns" if port == 5353 else "dns"
            return f"{label}-response ({answers} answer(s))"
        if port == 123 and len(data) >= 2 and (data[0] & 0x07) == 4:   # mode=server
            return f"ntp-response (stratum {data[1]})"
        if port == 137 and len(data) >= 4:
            return "netbios-response"
        if port == 161 and data[0] == 0x30:  # ASN.1 SEQUENCE
            return "snmp-response"
        if port == 1900 and data[:7] == b"HTTP/1.":
            return "ssdp-response"
    except (struct.error, IndexError):
        pass
    return f"udp-response ({len(data)}B)"


def risk_of(port: int) -> tuple[str, str, str] | None:
    """Return (level, tag, reason) for a port, or None if not catalogued."""
    return RISK_PORTS.get(port)


# ---------------------------------------------------------------------------
#  Cómo arreglarlo: un consejo concreto por etiqueta. Sale en el panel, en
#  'risks' y en los informes (findings[].fix).
# ---------------------------------------------------------------------------
REMEDIATIONS: dict[str, str] = {
    "telnet": "Apaga Telnet y usa SSH, mejor con llave que con contraseña.",
    "adb": "Usa la depuración solo por cable («adb usb») y apaga la inalámbrica cuando acabes.",
    "ipmi": "Cambia la contraseña de fábrica y pon ese puerto en una red aparte.",
    "redis": "Ponle contraseña («requirepass») y que escuche solo en 127.0.0.1.",
    "memcached": "Que escuche solo en 127.0.0.1 y apaga el UDP («-U 0»).",
    "docker": "Usa solo el socket del propio equipo. Si necesitas abrirlo, con TLS y certificados.",
    "rdp": "Si no lo usas, apágalo en Configuración. Si lo usas, activa la autenticación a nivel de red y actualiza Windows.",
    "vnc": "Ponle una contraseña larga y úsalo a través de SSH o una VPN.",
    "smb": "Actualiza el equipo, apaga SMBv1 y comparte solo las carpetas que hagan falta, con contraseña.",
    "netbios": "Apaga «NetBIOS sobre TCP/IP» en el adaptador de red si no tienes equipos muy antiguos.",
    "snmp": "Apágalo si no lo usas. Si lo usas, pasa a SNMPv3 y quita las claves «public» y «private».",
    "mssql": "Que escuche solo en 127.0.0.1, o permite solo las IP que la usan.",
    "mysql": "Que escuche solo en 127.0.0.1 («bind-address»), o permite solo las IP que la usan.",
    "postgresql": "Que escuche solo en localhost («listen_addresses»), o permite solo las IP que la usan.",
    "nfs": "Comparte cada carpeta solo con las IP que la usan y deja «root_squash» activado.",
    "upnp": "Ábrelo en el navegador para ver qué es. Si es UPnP y no lo usas, apágalo.",
    "k8s-api": "Quita el acceso anónimo y deja entrar solo por VPN.",
    "elasticsearch": "Activa la seguridad (usuario y TLS) y que escuche solo en la red privada.",
    "mongodb": "Activa la autenticación y que escuche solo en 127.0.0.1.",
    "oracle": "Que escuche solo en las IP que la usan y cambia las claves de fábrica.",
    "couchdb": "Crea el usuario administrador y que escuche solo en 127.0.0.1.",
    "rtsp": "Ponle usuario y contraseña a la cámara y no abras ese puerto a internet.",
    "mqtt": "Ponle usuario y contraseña al broker y que escuche solo en tu red.",
    "ntp": "Actualízalo y añade «restrict default noquery».",
    "syslog": "Mándalos por TLS y acepta solo los equipos que conoces.",
    "ssdp": "Apaga UPnP en el router si no lo necesitas.",
    "sip": "Usa SIP sobre TLS y contraseñas largas.",
    "tftp": "Apágalo. Si lo necesitas, que sea solo de lectura y para IP concretas.",
    "ftp": "Cámbialo por SFTP y quita la entrada sin contraseña.",
    # -- paneles web, según lo que reconoce 'fingerprint' --
    "web-luci": "Es el panel LuCI del router: ponle una contraseña larga, usa HTTPS y que no se abra desde internet.",
    "web-webfig": "Es el panel de MikroTik: limita qué IP pueden entrar y actualiza RouterOS.",
    "web-hnap": "Apaga la administración remota del router D-Link y actualízalo. Si ya no tiene actualizaciones, cámbialo.",
    "web-plain-http": "Entra por HTTPS si el aparato lo permite y cambia la contraseña de fábrica.",
}


# ---------------------------------------------------------------------------
#  Paneles web: reglas sobre lo que reconoce 'fingerprint'
#    (nivel, etiqueta, patrón, motivo) — se mira en servicio + título + pistas
# ---------------------------------------------------------------------------
WEB_PANEL_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("high", "web-hnap", re.compile(r"\bHNAP1?\b|\bD-Link\b", re.I),
     "Router D-Link con HNAP a la vista: tiene fallos conocidos que dejan entrar sin contraseña"),
    ("medium", "web-luci", re.compile(r"\bLuCI\b|OpenWrt", re.I),
     "Panel de un router OpenWrt, abierto a toda la red"),
    ("medium", "web-webfig", re.compile(r"\bWebFig\b|\bRouterOS\b|\bMikroTik\b", re.I),
     "Panel de un MikroTik, abierto a toda la red"),
)
# Plain-HTTP management detection: title/admin markers + cleartext scheme
_RX_ADMIN_TITLE = re.compile(r"\badmin\b|\brouter\b|\bgateway\b|\blogin\b|\bmanagement\b", re.I)


def match_web_finding(fp: dict) -> tuple[str, str, str] | None:
    """Return (level, tag, reason) for a fingerprint dict, or None."""
    if not isinstance(fp, dict) or fp.get("error"):
        return None
    blob = " ".join(
        str(fp.get(k, "")) for k in ("service", "title")
    ) + " " + " ".join(
        " ".join(v) for v in (fp.get("layers") or {}).values() if isinstance(v, list)
    )
    for level, tag, rx, reason in WEB_PANEL_RULES:
        if rx.search(blob):
            return level, tag, reason
    # cleartext HTTP that looks like a management UI (title hint or auth wall)
    if fp.get("scheme") == "http" and (
        (fp.get("status_code") in (200, 401))
        and (_RX_ADMIN_TITLE.search(str(fp.get("title", "")))
             or any("WWW-Authenticate" in str(x)
                    for x in (fp.get("layers") or {}).get("status", [])))
    ):
        return "medium", "web-plain-http", "Panel de administración sin cifrar: la contraseña viaja a la vista"
    return None


def fix_for(tag: str) -> str:
    """Concrete hardening tip for a risk tag ('' if unknown)."""
    return REMEDIATIONS.get(tag, "")


# ---------------------------------------------------------------------------
#  Para que se entienda: qué es cada puerto y qué parece cada aparato
# ---------------------------------------------------------------------------
PLAIN_NAMES: dict[int, str] = {
    21: "Archivos por FTP", 22: "Terminal remota (SSH)", 23: "Terminal antigua (Telnet)",
    25: "Correo", 53: "Nombres de internet (DNS)", 69: "Archivos por TFTP", 80: "Página web",
    81: "Página web", 110: "Correo", 111: "Servicios de Linux (RPC)", 123: "Hora (NTP)",
    135: "Servicios de Windows (RPC)", 137: "Nombre del equipo (NetBIOS)", 138: "NetBIOS",
    139: "Carpetas compartidas, modo antiguo", 143: "Correo", 161: "Gestión del aparato (SNMP)",
    443: "Página web segura", 445: "Carpetas compartidas", 465: "Correo", 500: "VPN (IPsec)",
    514: "Registros (syslog)", 554: "Vídeo de cámara", 587: "Correo", 623: "Control del servidor (IPMI)",
    631: "Impresora", 993: "Correo", 995: "Correo", 1194: "VPN (OpenVPN)",
    1433: "Base de datos SQL Server", 1521: "Base de datos Oracle", 1723: "VPN antigua (PPTP)",
    1883: "Mensajes de domótica (MQTT)", 1900: "Búsqueda de aparatos (UPnP)",
    2049: "Carpetas compartidas (NFS)", 2375: "Control de Docker", 2376: "Control de Docker",
    3000: "Web en pruebas", 3306: "Base de datos MySQL", 3389: "Escritorio remoto",
    3702: "Búsqueda de aparatos", 4443: "Página web segura", 4500: "VPN (IPsec)",
    5000: "Panel web o UPnP", 5060: "Telefonía (SIP)", 5061: "Telefonía (SIP)",
    5353: "Búsqueda de aparatos (mDNS)", 5355: "Nombres de Windows (LLMNR)",
    5432: "Base de datos PostgreSQL", 5555: "Depuración de Android (ADB)",
    5900: "Control de pantalla (VNC)", 5901: "Control de pantalla (VNC)", 5984: "Base de datos CouchDB",
    6379: "Base de datos Redis", 6443: "Control de Kubernetes", 8000: "Página web", 8008: "Página web",
    8009: "Recibir vídeo (Chromecast)", 8080: "Página web", 8081: "Página web", 8123: "Home Assistant",
    8443: "Página web segura", 8888: "Página web", 9000: "Página web", 9100: "Impresora",
    9200: "Buscador Elasticsearch", 9418: "Repositorios Git", 11211: "Memoria caché (Memcached)",
    27017: "Base de datos MongoDB",
    32400: "Servidor Plex", 62078: "Sincronizar con iTunes",
}

KIND_LABELS = {
    "router": "Router", "ordenador": "Ordenador", "movil": "Móvil o tableta", "impresora": "Impresora",
    "tele": "Tele o Chromecast", "servidor": "Servidor o disco en red", "placa": "Raspberry Pi",
    "hogar": "Aparato del hogar", "camara": "Cámara", "consola": "Consola", "aparato": "Aparato",
}

_NAME_HINTS = (
    ("movil", r"iphone|ipad|android|galaxy|pixel-?\d|redmi|xiaomi|oneplus|huawei-p|\bm[oó]vil\b|phone"),
    ("tele", r"\btv\b|-tv|tv-|bravia|roku|chromecast|firetv|webos|televis"),
    ("impresora", r"print|epson|brother|canon|officejet|laserjet|deskjet|impresora"),
    ("consola", r"\bps[345]\b|playstation|xbox|nintendo"),
    ("camara", r"\bcam|camera|hikvision|reolink|\bdvr\b|\bnvr\b"),
    ("servidor", r"\bnas\b|diskstation|synology|qnap|server|servidor|truenas|proxmox"),
    ("placa", r"raspberry|raspi|\brpi"),
    ("hogar", r"\bhue\b|bulb|bombilla|shelly|tasmota|esp[-_]|tuya|alexa|echo|sonos|roomba"),
    ("router", r"router|gateway|openwrt|fritz\.?box|livebox"),
    ("ordenador", r"desktop-|laptop|macbook|imac|\bpc\b|portatil|thinkpad"),
)
_VENDOR_HINTS = {
    "movil": {"OPPO", "vivo", "realme", "OnePlus", "Motorola", "Honor", "Tecno", "Infinix", "Fairphone", "Nothing", "Nokia"},
    "consola": {"Nintendo", "PlayStation", "Valve"},
    "camara": {"Hikvision", "Dahua", "EZVIZ", "Reolink", "Axis", "Ring"},
    "impresora": {"Epson", "Brother", "Kyocera", "Lexmark", "Ricoh", "Xerox", "Canon"},
    "servidor": {"Synology", "QNAP"},
    "placa": {"Raspberry Pi"},
    "hogar": {"Espressif", "Tuya", "Shelly", "IKEA", "Netatmo", "iRobot", "Roborock", "Dyson", "Philips Hue",
              "Sonos", "Bose", "Harman", "Arduino"},
    "tele": {"Roku", "Hisense", "Vestel", "Skyworth"},
}


def guess_kind(ip: str, hostname: str, vendor: str, ports, gateway: str = "", me: str = "") -> str:
    """Qué parece ser un aparato. Son pistas, no una certeza: si no hay, 'aparato'."""
    if ip and ip == gateway:
        return "router"
    if ip and ip == me:
        return "ordenador"
    ports = set(ports)
    for kind, rx in _NAME_HINTS:
        if hostname and re.search(rx, hostname, re.I):
            return kind
    if 62078 in ports:
        return "movil"           # solo lo abren los iPhone y los iPad
    if 9100 in ports:
        return "impresora"
    if 8009 in ports:
        return "tele"
    for kind, vendors in _VENDOR_HINTS.items():
        if vendor in vendors:
            return kind
    if 554 in ports:
        return "camara"
    if 32400 in ports:
        return "servidor"
    if 3389 in ports or 135 in ports:
        return "ordenador"
    return "aparato"


def short_hostname(hostname: str) -> str:
    """'nas.local' -> 'nas'; los nombres que solo repiten la IP no dicen nada."""
    name = re.sub(r"\.(local|lan|home|home\.arpa|localdomain|internal)\.?$", "", hostname.strip(), flags=re.I)
    return "" if re.fullmatch(r"[\d.\-_]+", name) else name


def display_name(ip: str, hostname: str, vendor: str, kind: str, me: str = "") -> str:
    """El nombre que se enseña: el suyo si lo tiene; si no, lo que parece."""
    if ip and ip == me:
        return "Este equipo"
    name = short_hostname(hostname)
    if name:
        return name
    if kind != "aparato":
        return KIND_LABELS[kind]
    return f"Aparato de {vendor}" if vendor else "Aparato sin nombre"


def plain_name(port: int, service: str = "") -> str:
    """'445' -> 'Carpetas compartidas'."""
    return PLAIN_NAMES.get(port) or (service if service and service != "unknown" else "Servicio sin identificar")


DEFAULT_HOST_TIMEOUT = 0.5
DEFAULT_PORT_TIMEOUT = 1.0
DEFAULT_HOST_WORKERS = 128
DEFAULT_PORT_WORKERS = 256
DEFAULT_UDP_TIMEOUT = 2.0
DEFAULT_UDP_WORKERS = 128


@dataclass
class PortResult:
    port: int
    state: str              # "open" | "closed" | "filtered"
    service: str
    banner: str = ""
    risk: str = ""          # risk tag when the service is catalogued ("redis", "smb"…)
    risk_level: str = ""    # "high" | "medium" | ""


@dataclass
class UdpResult:
    port: int
    state: str              # "open" | "open|filtered" | "closed" | "filtered"
    service: str
    response: str = ""
    risk: str = ""
    risk_level: str = ""


@dataclass
class HostRecord:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    alive: bool = False
    ports: list[PortResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip, "hostname": self.hostname, "mac": self.mac,
            "vendor": self.vendor, "alive": self.alive,
            "ports": [{"port": p.port, "state": p.state, "service": p.service,
                       "banner": p.banner, "risk": p.risk,
                       "risk_level": p.risk_level} for p in self.ports],
        }


class Session:
    """Lo que se ha encontrado y los ajustes. La comparten la consola y el panel."""

    def __init__(self, ansi: Ansi, color: bool, ping: bool) -> None:
        self.ansi = ansi
        self.color = color
        self.ping_sweep = ping
        self.subnet: str = detect_default_subnet()
        self.host_timeout: float = DEFAULT_HOST_TIMEOUT
        self.port_timeout: float = DEFAULT_PORT_TIMEOUT
        self.host_workers: int = DEFAULT_HOST_WORKERS
        self.port_workers: int = DEFAULT_PORT_WORKERS
        self.udp_timeout: float = DEFAULT_UDP_TIMEOUT
        self.udp_workers: int = DEFAULT_UDP_WORKERS
        self.max_high: int | None = None      # risk gate: fail if high findings exceed
        self.max_medium: int | None = None    # risk gate: fail if medium findings exceed
        self.target: str = ""
        self.port_range: str = "top100"
        self.history: list[str] = []
        self.log_path: str = ""
        self.ips_scanned: int = 0
        self.ports_tested: int = 0
        self.start_time: float = time.time()
        self.quit: bool = False
        self.last_hosts: list[HostRecord] = []
        self.hosts_target: str = ""          # network the host list belongs to
        self.last_results: dict[str, list[PortResult]] = {}
        self.udp_range: str = "top"
        self.last_udp: dict[str, list[UdpResult]] = {}
        self.last_fingerprints: dict[str, dict] = {}   # "ip:port" -> fingerprint dict
        self.profile_name: str = ""
        self.last_elapsed: float = 0.0
        self.me: str = detect_local_ip()
        self.gateway: str = default_gateway()
        self.stop = threading.Event()        # el botón «Parar» del panel
        self.listener = None                 # el panel se apunta aquí para ir contándolo

    def aim(self) -> str:
        """Lo que se va a mirar: lo que se haya elegido o, si no, la red de este equipo."""
        return self.target or self.subnet

    def emit(self, kind: str, **data) -> None:
        if self.listener is not None:
            self.listener(kind, data)

    def prompt(self) -> str:
        a = self.ansi
        profile = f" {a.yellow}@{self.profile_name}{a.reset}" if self.profile_name else ""
        return (f"{a.bold}{a.b_green}netspectre{a.reset} {a.cyan}{self.aim()}{a.reset}{profile} "
                f"{a.bold}{a.b_green}>{a.reset} ")

    def uptime(self) -> str:
        secs = int(time.time() - self.start_time)
        h, rem = divmod(secs, 3600)
        m, s = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"

    def log(self, line: str) -> None:
        if self.log_path:
            try:
                with open(self.log_path, "a", encoding="utf-8", errors="replace") as fh:
                    fh.write(line.rstrip("\n") + "\n")
            except OSError as exc:
                error(self.ansi, f"no he podido escribir el registro: {exc}")


# ============================================================
#  Networking helpers
# ============================================================

def detect_local_ip() -> str:
    """Best-effort local address via a UDP socket (no packet is actually sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))  # just picks a route; UDP sends nothing here
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return "127.0.0.1"


def detect_default_subnet() -> str:
    try:
        return str(ipaddress.ip_network(f"{detect_local_ip()}/24", strict=False))
    except (OSError, ValueError):
        return "192.168.1.0/24"


# Tailscale le pone a cada aparato una dirección de este rango (el CGNAT 100.64.0.0/10).
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def _own_ipv4s() -> list[str]:
    """Las direcciones IPv4 de este equipo, según lo que sabe el sistema."""
    ips: set[str] = set()
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return list(ips)


def tailscale_ip() -> str:
    """La dirección de Tailscale de este equipo, o '' si no la hay."""
    exes = ["tailscale"]
    if _IS_WIN:
        exes.append(r"C:\Program Files\Tailscale\tailscale.exe")
    else:
        exes.append("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
    for exe in exes:                                  # primero, preguntarle al propio Tailscale
        if exe != "tailscale" and not os.path.exists(exe):
            continue
        try:
            out = subprocess.run([exe, "ip", "-4"], capture_output=True, text=True,  # noqa: S603
                                 errors="replace", timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            try:
                if ipaddress.ip_address(line.strip()) in _TAILSCALE_NET:
                    return line.strip()
            except ValueError:
                continue
    for ip in _own_ipv4s():                           # si no, mirar las direcciones del equipo
        try:
            if ipaddress.ip_address(ip) in _TAILSCALE_NET:
                return ip
        except ValueError:
            continue
    return ""


def resolve_ptr(ip: str, timeout: float = 0.4) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def tcp_probe(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except OSError:
        return False


def tcp_alive(ip: str, port: int, timeout: float) -> bool:
    """Host-liveness probe: an open port (handshake) and a closed one (RST/refused)
    both prove the host is up. Only silence (timeout/filtered) counts as down."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            _refuse_fast(s, timeout)
            rc = s.connect_ex((ip, port))
            return rc == 0 or rc in REFUSED_CODES
    except OSError:
        return False


def _read_banner(sock: socket.socket) -> str:
    try:
        sock.settimeout(0.8)
        data = sock.recv(128)
        return data.decode("utf-8", errors="replace").strip()
    except (OSError, UnicodeDecodeError):
        return ""


def _http_probe(ip: str, port: int) -> str:
    """HEAD / over plaintext HTTP -> 'HTTP/1.1 200 OK · nginx/1.24.0' (status + Server)."""
    data = b""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            s.connect((ip, port))
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n"
                      f"User-Agent: NetSpectre/{__version__}\r\n\r\n".encode())
            while b"\r\n\r\n" not in data and len(data) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                data += chunk
    except OSError:
        pass
    lines = data.decode("utf-8", errors="replace").splitlines()
    if not lines:
        return ""
    status = lines[0].strip()
    server = next((ln.split(":", 1)[1].strip() for ln in lines[1:]
                   if ln.lower().startswith("server:")), "")
    return f"{status} · {server}" if server else status


def audit_port(ip: str, port: int, timeout: float) -> PortResult:
    """Single-port TCP connect audit with service guess + banner grab."""
    risk = RISK_PORTS.get(port)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            _refuse_fast(s, timeout)
            rc = s.connect_ex((ip, port))
            if rc == 0:
                banner = ""
                if port in TLS_PORTS:
                    banner = "(tls)"  # plaintext probes would mislead; port state is enough
                elif port in HTTP_PORTS:
                    banner = _http_probe(ip, port)
                elif port in BANNER_PORTS:
                    banner = _read_banner(s)
                first = banner.splitlines()[0].strip() if banner else ""
                return PortResult(port, "open", SERVICE_HINTS.get(port, "unknown"), first,
                                  risk[1] if risk else "", risk[0] if risk else "")
            if rc in REFUSED_CODES:  # RST: the host is there, the port is closed
                return PortResult(port, "closed", SERVICE_HINTS.get(port, "unknown"))
            return PortResult(port, "filtered", SERVICE_HINTS.get(port, "unknown"))
    except OSError:
        return PortResult(port, "filtered", SERVICE_HINTS.get(port, "unknown"))


def udp_probe(ip: str, port: int, timeout: float, retries: int = 2) -> UdpResult:
    """One UDP probe: send a service-aware payload and classify the answer.

    The socket is *connected* so the OS hands ICMP "port unreachable" back to us
    (ECONNREFUSED on Linux/macOS, WSAECONNRESET on Windows). Without that, closed
    ports look exactly like silent ones and every probe ends up 'open|filtered'.
    Only a real answer marks the port 'open' and makes it a risk finding.
    """
    service = UDP_SERVICES.get(port, f"udp/{port}")
    risk = UDP_RISK.get(port)
    payload = UDP_PAYLOAD_BUILDERS.get(port, lambda: b"\x00")()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            for _ in range(retries + 1):
                try:
                    s.send(payload)
                    data = s.recv(4096)
                except (ConnectionRefusedError, ConnectionResetError):
                    return UdpResult(port, "closed", service)
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    return UdpResult(port, "filtered", service)
                return UdpResult(port, "open", service, _classify_udp_response(port, data),
                                 risk[1] if risk else "", risk[0] if risk else "")
            return UdpResult(port, "open|filtered", service)   # silence: unconfirmed
    except OSError:
        return UdpResult(port, "filtered", service)


def parse_ports(spec: str) -> list[int]:
    """Parse 'top100' | '80,443' | '20-25' | mixtures like '22,80,1000-2000'."""
    spec = spec.strip().lower()
    if spec in ("top100", "top", "default", ""):
        return TOP_PORTS
    if spec in ("all", "1-65535"):
        return list(range(1, 65536))
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                a, b = int(lo), int(hi)
            except ValueError:
                raise ValueError(f"rango de puertos no válido: {part!r}") from None
            if not (0 < a <= b <= 65535):
                raise ValueError(f"rango de puertos fuera de límites: {part!r}")
            if b - a > 65535:
                raise ValueError(f"rango demasiado grande: {part!r}")
            ports.update(range(a, b + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                raise ValueError(f"puerto no válido: {part!r}") from None
            if not (1 <= p <= 65535):
                raise ValueError(f"puerto fuera de límites: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("no has puesto ningún puerto")
    return sorted(ports)


# ---- ICMP ping (raw socket, platform-aware) ------------------------------

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def icmp_ping(ip: str, timeout: float = 0.8) -> bool:
    """Send one ICMP echo; requires root/Administrator. Returns True on echo reply."""
    proto = socket.IPPROTO_ICMP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    except PermissionError:
        raise
    try:
        s.settimeout(timeout)
        ident = os.getpid() & 0xFFFF
        header = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        payload = b"netspectre-probe"
        packet = header + payload
        packet = packet[:2] + struct.pack("!H", _checksum(packet)) + packet[4:]
        s.sendto(packet, (ip, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.0, deadline - time.time())
            s.settimeout(remaining)
            try:
                data, addr = s.recvfrom(1024)
            except socket.timeout:
                return False
            if addr[0] != ip or len(data) < 20:
                continue
            ihl = (data[0] & 0x0F) * 4
            icmp = data[ihl:]
            if len(icmp) >= 8 and icmp[0] == 0:
                rid = struct.unpack("!H", icmp[4:6])[0]
                if rid == ident:
                    return True
        return False
    finally:
        s.close()


BOGUS_MACS = {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}
_MAC_RE = re.compile(r"([0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})")


def _arp_entries() -> list[tuple[str, str, str]]:
    """(ip, MAC, state) rows from the OS neighbour cache (ip neigh / arp -a / arp -an).
    `state` is the Linux NUD state (REACHABLE, STALE…) or '' when the tool has none."""
    rows: list[tuple[str, str, str]] = []
    try:
        if _IS_WIN:
            cmd = ["arp", "-a"]
        elif shutil.which("ip"):
            cmd = ["ip", "neigh"]
        else:
            cmd = ["arp", "-an"]
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace",  # noqa: S603
                             timeout=6)
        text = res.stdout
    except (OSError, subprocess.SubprocessError):
        return rows
    for line in text.splitlines():
        ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        macm = _MAC_RE.search(line)
        if ipm and macm:
            # macOS prints '0:1b:63:a:b:c' — normalise every octet to two digits
            mac = ":".join(part.zfill(2) for part in re.split("[:-]", macm.group(1))).upper()
            state = line.split()[-1].upper() if " lladdr " in line else ""
            rows.append((ipm.group(1), mac, state))
    return rows


_EXTRA_VENDORS = {"525400": "QEMU/KVM", "0A0027": "VirtualBox"}   # no están en la lista oficial
_VENDORS: dict[str, str] = {}


def _data_file(name: str) -> str:
    """Un archivo que viene con el programa: al lado del código, o instalado con pip."""
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in (here, os.path.join(sys.prefix, "share", "netspectre")):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return ""


def vendor_of(mac: str) -> str:
    """Marca del aparato según su MAC ('' si no se conoce). Lee marcas.txt una vez."""
    if not _VENDORS:
        _VENDORS.update(_EXTRA_VENDORS)
        path = _data_file("marcas.txt")
        if path:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    name, sep, prefixes = line.rstrip("\n").partition("=")
                    if sep and not line.startswith("#"):
                        _VENDORS.update(dict.fromkeys(prefixes.split(), name))
    return _VENDORS.get(re.sub(r"[^0-9A-Fa-f]", "", mac)[:6].upper(), "")


def is_private_mac(mac: str) -> bool:
    """MAC inventada por el aparato (los móviles lo hacen para que no los sigan)."""
    try:
        return bool(int(mac[:2], 16) & 2)
    except ValueError:
        return False


def default_gateway() -> str:
    """IP del router según el sistema ('' si no se puede saber)."""
    if _IS_WIN:
        cmd, rx = ["route", "print", "-4", "0.0.0.0"], r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+(?:\.\d+){3})"
    elif shutil.which("ip"):
        cmd, rx = ["ip", "-4", "route", "show", "default"], r"default via (\d+(?:\.\d+){3})"
    else:
        cmd, rx = ["route", "-n", "get", "default"], r"gateway: (\d+(?:\.\d+){3})"
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5).stdout  # noqa: S603
    except (OSError, subprocess.SubprocessError):
        return ""
    found = re.search(rx, out)
    return found.group(1) if found else ""


def local_subnets() -> list[str]:
    """Las redes de este equipo, primero la que sale a internet."""
    nets = [detect_default_subnet()]
    try:
        ips = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        ips = []
    for ip in ips:
        net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        if net not in nets and not ip.startswith(("127.", "169.254.")):
            nets.append(net)
    return nets


def arp_table() -> dict[str, tuple[str, str]]:
    """MAC y marca de los vecinos que conoce el sistema (ip/arp en cada plataforma)."""
    return {ip: (mac, vendor_of(mac)) for ip, mac, _ in _arp_entries()
            if mac not in BOGUS_MACS}


# ============================================================
#  Escaneos
# ============================================================

def _cancel_pool(pool: cf.ThreadPoolExecutor) -> None:
    """Ctrl+C: tira lo que quedaba en la cola para contestar al momento
    (solo terminan las pruebas que ya estaban en marcha)."""
    try:
        pool.shutdown(wait=False, cancel_futures=True)
    except TypeError:  # Python 3.8 no tiene cancel_futures
        pool.shutdown(wait=False)


class Progress:
    """La barra de una sola línea de la consola. Con --plain o sin terminal no sale."""

    def __init__(self, session: Session, label: str, total: int) -> None:
        self.session, self.label, self.total = session, label, max(1, total)
        self.done, self.last, self.extra = 0, 0.0, ""
        self.live = not session.ansi.quiet and sys.stdout.isatty()

    def step(self, extra: str = "") -> None:
        """Una prueba más. También mira si alguien ha pulsado «Parar» en el panel."""
        self.done += 1
        self.extra = extra
        if self.session.stop.is_set():
            raise KeyboardInterrupt
        now = time.time()
        if now - self.last < 0.1 and self.done < self.total:
            return
        self.last = now
        self.session.emit("progress", done=self.done, total=self.total)
        if self.live:
            a, part = self.session.ansi, self.done / self.total
            bar = "█" * int(part * 24) + "░" * (24 - int(part * 24))
            text = f"{self.label}  {a.b_green}{bar}{a.reset} {int(part * 100):>3} %  {a.gray}{extra}{a.reset}"
            print("\r  " + pad(text, 76), end="", flush=True)

    def clear(self) -> None:
        if self.live:
            print("\r" + " " * 79 + "\r", end="", flush=True)


def scan_hosts(session: Session, target: str) -> list[HostRecord]:
    """Busca los aparatos encendidos. Uno está encendido si acepta *o rechaza* una
    conexión en PROBE_PORTS, si contesta al ping (ping_sweep) o si, estando en la
    misma red, contestó al ARP: así salen también los que tienen cortafuegos."""
    a = session.ansi
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        error(a, f"objetivo no válido: {exc}")
        return []
    addrs = [net.network_address] if net.num_addresses == 1 else list(net.hosts())
    total = len(addrs)
    if total > 4096:
        warn(a, f"son {total} direcciones: va a tardar. Prueba con una red más pequeña")

    records: dict[str, HostRecord] = {str(ip): HostRecord(ip=str(ip)) for ip in addrs}
    arp_before = {ip: mac for ip, mac, _ in _arp_entries()}
    raw_warned = threading.Event()
    started = time.time()
    found = 0
    progress = Progress(session, "Buscando aparatos", total)

    def check(ip: str) -> str | None:
        """Nombre del equipo ('' si no tiene) si contesta; None si no."""
        alive = False
        if session.ping_sweep:
            try:
                alive = icmp_ping(ip, session.host_timeout)
            except PermissionError:
                session.ping_sweep = False
                if not raw_warned.is_set():
                    raw_warned.set()
                    warn(a, "el ping necesita permisos de administrador: sigo sin él")
            except OSError:
                pass
        if not alive:
            alive = any(tcp_alive(ip, port, session.host_timeout) for port in PROBE_PORTS)
        return resolve_ptr(ip) if alive else None

    def mark_up(ip: str, hostname: str, mac: str = "", via: str = "") -> None:
        nonlocal found
        rec = records[ip]
        rec.alive, rec.hostname = True, hostname
        if mac and mac not in BOGUS_MACS:
            rec.mac, rec.vendor = mac, vendor_of(mac)
        found += 1
        session.emit("host", host=rec)
        session.log(f"HOST-UP {ip} {rec.hostname} {rec.mac} {via}".rstrip())

    def finish(complete: bool) -> list[HostRecord]:
        alive = sorted((r for r in records.values() if r.alive),
                       key=lambda r: ipaddress.ip_address(r.ip))
        session.last_hosts = alive
        session.hosts_target = str(net) if complete else ""  # una lista a medias no se reutiliza
        return alive

    with cf.ThreadPoolExecutor(max_workers=session.host_workers) as pool:
        futs = {pool.submit(check, str(ip)): str(ip) for ip in addrs}
        try:
            for fut in cf.as_completed(futs):
                ip = futs[fut]
                session.ips_scanned += 1
                try:
                    hostname = fut.result()
                except Exception:  # noqa: BLE001 - que falle una prueba no para el resto
                    hostname = None
                if hostname is not None:
                    mark_up(ip, hostname, arp_before.get(ip, ""))
                progress.step(f"{found} {'encontrado' if found == 1 else 'encontrados'}")
        except KeyboardInterrupt:
            _cancel_pool(pool)
            progress.clear()
            finish(complete=False)
            raise

    # Repaso del ARP: al probar cada IP el sistema ha preguntado por ella, así que un
    # vecino que contestó está encendido aunque su cortafuegos no diga nada. Solo valen
    # las entradas nuevas (o REACHABLE): las viejas pueden ser de aparatos que ya no están.
    for ip, mac, state in _arp_entries():
        rec = records.get(ip)
        if rec is None or mac in BOGUS_MACS:
            continue
        if rec.alive:
            if not rec.mac:
                rec.mac, rec.vendor = mac, vendor_of(mac)
                session.emit("host", host=rec)
        elif ip not in arp_before or state == "REACHABLE":
            mark_up(ip, resolve_ptr(ip), mac, via="arp")

    progress.clear()
    alive = finish(complete=True)
    session.last_elapsed = time.time() - started
    return alive


def _live_ips(session: Session, target: str) -> list[str]:
    """Direcciones que hay que mirar: una IP suelta, tal cual; una red, sus aparatos
    encendidos. La lista de 'hosts' solo se reutiliza si es de esa misma red y está
    entera; si no, se busca primero. ValueError si el objetivo no vale."""
    net = ipaddress.ip_network(target, strict=False)
    if "/" not in target:
        return [str(net.network_address)]
    if session.last_hosts and session.hosts_target == str(net):
        return [h.ip for h in session.last_hosts]
    return [h.ip for h in scan_hosts(session, target)]


def scan_ports(session: Session, target: str, port_list: list[int]) -> dict[str, list[PortResult]]:
    """Prueba cada puerto TCP de cada aparato y se queda con los abiertos."""
    a = session.ansi
    try:
        ips = _live_ips(session, target)
    except ValueError:
        error(a, f"objetivo no válido: {target!r}")
        return {}
    if not ips:
        return {}
    results: dict[str, list[PortResult]] = {}
    started = time.time()
    found = 0
    progress = Progress(session, "Mirando puertos", len(ips) * len(port_list))
    session.emit("progress", done=0, total=progress.total)

    with cf.ThreadPoolExecutor(max_workers=session.port_workers) as pool:
        try:
            for ip in ips:
                open_ports: list[PortResult] = []
                results[ip] = open_ports
                futs = [pool.submit(audit_port, ip, port, session.port_timeout) for port in port_list]
                for fut in cf.as_completed(futs):
                    session.ports_tested += 1
                    progress.step(f"{ip} · {found} {'abierto' if found == 1 else 'abiertos'}")
                    try:
                        res = fut.result()
                    except Exception:  # noqa: BLE001
                        continue
                    if res.state != "open":
                        continue
                    found += 1
                    open_ports.append(res)
                    session.emit("port", ip=ip, proto="tcp", port=res)
                    session.log(f"PORT-OPEN {ip} {res.port} {res.service} "
                                f"{('RISK=' + res.risk) if res.risk else '-'} {res.banner}")
                open_ports.sort(key=lambda r: r.port)
        except KeyboardInterrupt:
            _cancel_pool(pool)
            progress.clear()
            for lst in results.values():
                lst.sort(key=lambda r: r.port)
            session.last_results = results   # a medias, como promete la consola
            raise
    progress.clear()
    session.last_results = results
    session.last_elapsed = time.time() - started
    return results


def scan_udp(session: Session, target: str, port_list: list[int]) -> dict[str, list[UdpResult]]:
    """Lo mismo con UDP. Solo cuenta como abierto lo que contesta."""
    a = session.ansi
    try:
        ips = _live_ips(session, target)
    except ValueError:
        error(a, f"objetivo no válido: {target!r}")
        return {}
    if not ips:
        return {}
    results: dict[str, list[UdpResult]] = {}
    started = time.time()
    progress = Progress(session, "Mirando UDP", len(ips) * len(port_list))
    session.emit("progress", done=0, total=progress.total)

    with cf.ThreadPoolExecutor(max_workers=session.udp_workers) as pool:
        try:
            for ip in ips:
                hits: list[UdpResult] = []
                results[ip] = hits
                futs = [pool.submit(udp_probe, ip, port, session.udp_timeout, 1) for port in port_list]
                for fut in cf.as_completed(futs):
                    session.ports_tested += 1
                    progress.step(ip)
                    try:
                        res = fut.result()
                    except Exception:  # noqa: BLE001 - que falle una prueba no para el resto
                        continue
                    if res.state not in ("open", "open|filtered"):
                        continue
                    hits.append(res)
                    session.log(f"UDP-{res.state.upper()} {ip} {res.port} {res.service} {res.response}".rstrip())
                    if res.state == "open":
                        session.emit("port", ip=ip, proto="udp", port=res)
                hits.sort(key=lambda r: (r.state != "open", r.port))
        except KeyboardInterrupt:
            _cancel_pool(pool)
            progress.clear()
            session.last_udp = results
            raise
    progress.clear()
    session.last_udp = results
    session.last_elapsed = time.time() - started
    return results


# ---------------------------------------------------------------------------
#  Webs: el motor asíncrono necesita aiohttp, así que se carga solo al usarlo
# ---------------------------------------------------------------------------

HTTP_FP_PORTS = (80, 443, 8080, 8443, 81, 5000, 8000, 8008, 8081, 8123, 8888, 9000)
FP_DISCOVERY_PORTS = (80, 443, 8080)   # si hay aparatos pero aún no se han mirado sus puertos
FP_DEFAULT_TIMEOUT = 4.0
FP_MAX_TARGETS = 200


def _get_fingerprinter_class():
    """La clase del motor, o (None, error) si falta aiohttp."""
    try:
        from http_fingerprinter import HTTPFingerprinter
    except ImportError as exc:
        return None, str(exc)
    return HTTPFingerprinter, ""


def web_targets(session: Session) -> list[tuple[str, int]]:
    """Los puertos abiertos del último escaneo que parecen una web."""
    return [(ip, p.port) for ip, ports in session.last_results.items() for p in ports
            if p.state == "open" and (p.port in HTTP_FP_PORTS or "http" in p.service.lower())]


def scan_web(session: Session, targets: list[tuple[str, int]]) -> list:
    """Pregunta a cada web qué es. Lo guarda en la sesión y devuelve los resultados."""
    fp_cls, _ = _get_fingerprinter_class()
    if fp_cls is None or not targets:
        return []
    fp = fp_cls(timeout=FP_DEFAULT_TIMEOUT, overall_timeout=FP_DEFAULT_TIMEOUT * 4)
    targets = targets[:FP_MAX_TARGETS]
    try:
        results = asyncio.run(fp.fingerprint_many(targets))
    except RuntimeError:
        # ya hay un bucle de eventos en marcha: se hace en otro hilo
        with cf.ThreadPoolExecutor(max_workers=1) as ex:
            results = ex.submit(asyncio.run, fp.fingerprint_many(targets)).result()
    for r in results:
        session.last_fingerprints[f"{r.target}:{r.port}"] = r.as_dict()
    return results


# ============================================================
#  Tablas de la consola
# ============================================================

SPANISH_LEVEL = {"high": "PELIGRO", "medium": "REVISAR"}


def level_badge(ansi: Ansi, level: str) -> str:
    """'PELIGRO' en rojo, 'REVISAR' en amarillo, '' si no hay nada que decir."""
    if level == "high":
        return f"{ansi.bold}{ansi.b_red}PELIGRO{ansi.reset}"
    return f"{ansi.yellow}REVISAR{ansi.reset}" if level == "medium" else ""


def count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def counts_text(ansi: Ansi, high: int, medium: int) -> str:
    """'2 peligros y 1 por revisar', con sus colores."""
    parts = []
    if high:
        parts.append(c(ansi, "b_red", count(high, "peligro", "peligros")))
    if medium:
        parts.append(c(ansi, "yellow", f"{medium} por revisar"))
    return " y ".join(parts) or c(ansi, "b_green", "nada peligroso")


def _cut(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def _host_info(session: Session, ip: str) -> tuple[str, str]:
    """(nombre, marca) de una IP de la última lista, para encabezar sus puertos."""
    rec = next((h for h in session.last_hosts if h.ip == ip), None)
    if rec is None:
        return "", ""
    kind = guess_kind(ip, rec.hostname, rec.vendor, [p.port for p in session.last_results.get(ip, [])],
                      session.gateway, session.me)
    return display_name(ip, rec.hostname, rec.vendor, kind, session.me), rec.vendor


def print_hosts_table(session: Session, hosts: list[HostRecord]) -> None:
    a = session.ansi
    if not hosts:
        warn(a, "no ha contestado nadie. Mira que la red sea la tuya («set target») o dale más tiempo"
                " («set host_timeout 1.5»)")
        return
    box_title(a, f"Aparatos ({len(hosts)})")
    narrow = columns() < NARROW
    if not narrow:
        print(f"  {a.gray}{'IP':<16} {'NOMBRE':<25} {'MARCA':<15} MAC{a.reset}")
    for h in hosts:
        name, vendor = _host_info(session, h.ip)
        brand = vendor or ("MAC privada" if h.mac and is_private_mac(h.mac) else "")
        if narrow:
            print(f"  {h.ip:<16}{c(a, 'white', _cut(name, max(12, columns() - 19)))}")
            continue
        print(f"  {h.ip:<16} {pad(c(a, 'white', _cut(name, 24)), 25)} {_cut(brand, 15):<15} "
              f"{a.gray}{h.mac}{a.reset}")
    print()


def print_ports_table(session: Session, results: dict, proto: str = "tcp") -> None:
    """Los puertos abiertos, agrupados por aparato."""
    a = session.ansi
    rows = {ip: [p for p in lst if p.state == "open"] for ip, lst in results.items()}
    rows = {ip: lst for ip, lst in rows.items() if lst}
    if not rows:
        print()
        ok(a, "ningún aparato tiene puertos abiertos" + (" por UDP" if proto == "udp" else ""))
        return
    narrow = columns() < NARROW
    for ip in sorted(rows, key=_ip_sort_key):
        name, vendor = _host_info(session, ip)
        extra = name if narrow else " · ".join(x for x in (name, vendor) if x)
        print(f"\n  {a.bold}{a.b_cyan}{ip}{a.reset}  {a.gray}{extra}{a.reset}")
        for p in rows[ip]:
            fp = session.last_fingerprints.get(f"{ip}:{p.port}") if proto == "tcp" else None
            detail = p.banner if proto == "tcp" else ""
            if isinstance(fp, dict) and not fp.get("error"):
                detail = " · ".join(x for x in (fp.get("service"), str(fp.get("title") or "").strip()) if x)
            badge = level_badge(a, p.risk_level)
            if narrow:
                room = max(10, columns() - 12 - (vlen(badge) + 1 if badge else 0))
                print(f"    {pad(c(a, 'white', p.port), 7)}{pad(_cut(plain_name(p.port, p.service), room), room)}"
                      f"{' ' + badge if badge else ''}".rstrip())
                continue
            print(f"    {pad(c(a, 'white', f'{p.port}/{proto}'), 11)}{_cut(plain_name(p.port, p.service), 35):<36}"
                  f"{pad(badge, 8)} {a.gray}{_cut(detail, 30)}{a.reset}")
    print()


# ============================================================
#  Comandos
# ============================================================

@dataclass
class Command:
    name: str
    help_text: str
    usage: str
    run: "callable[[Session, list[str]], None]"
    aliases: tuple[str, ...] = ()
    group: str = "buscar"


def validate_target(ansi: Ansi, target: str):
    """La red del objetivo, o None después de decir qué está mal."""
    try:
        return ipaddress.ip_network(target, strict=False)
    except ValueError:
        error(ansi, f"objetivo no válido: {target!r}. Escribe una IP o una red, como 192.168.1.0/24")
        return None


def looks_like_port_spec(text: str) -> bool:
    t = text.strip().lower()
    if t in ("top100", "top", "default", "all", "1-65535"):
        return True
    return bool(re.fullmatch(r"\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*", t))


def split_target_and_ports(args: list[str]) -> tuple[str, str]:
    """'192.168.1.5 22,80' en cualquier orden -> (objetivo, puertos)."""
    target, spec = "", ""
    for arg in args:
        if not target and not looks_like_port_spec(arg):
            target = arg
        elif not spec:
            spec = arg
    return target, spec


GROUP_TITLES = {"buscar": "Buscar", "ajustes": "Ajustes", "guardar": "Guardar", "otros": "Otros"}


def cmd_help(session: Session, args: list[str]) -> None:
    a = session.ansi
    if args:
        cmd = COMMANDS.get(args[0].lower())
        if not cmd:
            unknown_command(session, args[0])
            return
        print(f"\n  {a.bold}{a.b_cyan}{cmd.name}{a.reset}  {cmd.help_text}")
        print(f"  {a.gray}se escribe{a.reset}  {cmd.usage}")
        if cmd.aliases:
            print(f"  {a.gray}también{a.reset}     {', '.join(cmd.aliases)}")
        print()
        return
    for key, title in GROUP_TITLES.items():
        box_title(a, title)
        for cmd in _UNIQUE:
            if cmd.group == key:
                alias = cmd.aliases[0] if cmd.aliases else ""
                text = cmd.help_text if columns() < NARROW else f"{cmd.help_text:<46}{a.gray}{alias}{a.reset}"
                print(f"  {pad(c(a, 'b_cyan', cmd.name), 13)}{text}")
    print(f"\n  {a.gray}«help ports» explica un comando. Con el tabulador se completan solos.{a.reset}\n")


def unknown_command(session: Session, name: str) -> None:
    near = difflib.get_close_matches(name.lower(), COMMANDS, n=1, cutoff=0.6)
    hint = f"¿Querías decir «{near[0]}»?" if near else "Escribe «help» para ver los que hay."
    error(session.ansi, f"no conozco el comando {name!r}. {hint}")


def apply_set(session: Session, key: str, value: str) -> str:
    """Comprueba y aplica un ajuste. Devuelve el mensaje; ValueError, con el texto
    para enseñar, si el valor no vale. Lo usan 'set' y los perfiles."""
    key = key.lower()
    if key == "target":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"objetivo no válido: {value!r}. Escribe una IP o una red, "
                             "como 192.168.1.0/24") from None
        session.target = value
        return f"objetivo: {value}"
    if key == "port_range":
        parse_ports(value)
        session.port_range = value
        return f"port_range: {value}"
    if key in ("host_timeout", "port_timeout", "udp_timeout"):
        limits = {"host_timeout": (0.05, 10), "port_timeout": (0.05, 10), "udp_timeout": (0.5, 15)}
        lo, hi = limits[key]
        try:
            v = float(value.rstrip("s"))
            if not (lo <= v <= hi):
                raise ValueError
        except ValueError:
            raise ValueError(f"{key} tiene que ser un número entre {lo} y {hi} (segundos)") from None
        setattr(session, key, v)
        return f"{key}: {v} s"
    if key in ("workers", "port_workers", "udp_workers"):
        limits = {"workers": (1, 1024), "port_workers": (1, 2048), "udp_workers": (1, 1024)}
        lo, hi = limits[key]
        try:
            v = int(value)
            if not (lo <= v <= hi):
                raise ValueError
        except ValueError:
            raise ValueError(f"{key} tiene que ser un número entero entre {lo} y {hi}") from None
        setattr(session, "host_workers" if key == "workers" else key, v)
        return f"{key}: {v}"
    if key == "udp_range":
        if value not in ("top", "top100", "default", "all"):
            parse_ports(value)
        session.udp_range = value
        return f"udp_range: {value}"
    if key in ("max_high", "max_medium"):
        v = value.strip().lower()
        if v in ("off", "none", "no", ""):
            setattr(session, key, None)
            return f"{key}: sin límite"
        try:
            n = int(v)
            if n < 0:
                raise ValueError
        except ValueError:
            raise ValueError(f"{key} tiene que ser un número (0 o más) u «off»") from None
        setattr(session, key, n)
        return f"{key}: {n}"
    if key == "ping_sweep":
        if value.lower() in ("on", "true", "1", "yes", "si", "sí"):
            session.ping_sweep = True
            return "ping_sweep: sí (necesita permisos de administrador)"
        if value.lower() in ("off", "false", "0", "no"):
            session.ping_sweep = False
            return "ping_sweep: no"
        raise ValueError("ping_sweep solo admite «on» u «off»")
    raise ValueError(f"no conozco el ajuste {key!r}. Escribe «set» para ver los que hay")


def cmd_set(session: Session, args: list[str]) -> None:
    a = session.ansi
    if not args:
        limit = lambda n: "sin límite" if n is None else str(n)  # noqa: E731
        rows = [
            ("target", session.aim(), "qué red o qué IP mirar"),
            ("port_range", session.port_range, "top100, all, 22,80,443 o 1000-2000"),
            ("udp_range", session.udp_range, "top, all o una lista como 53,123"),
            ("host_timeout", f"{session.host_timeout} s", "cuánto espera a cada aparato"),
            ("port_timeout", f"{session.port_timeout} s", "cuánto espera a cada puerto"),
            ("udp_timeout", f"{session.udp_timeout} s", "cuánto espera por UDP"),
            ("workers", str(session.host_workers), "aparatos a la vez"),
            ("port_workers", str(session.port_workers), "puertos a la vez"),
            ("udp_workers", str(session.udp_workers), "puertos UDP a la vez"),
            ("ping_sweep", "sí" if session.ping_sweep else "no", "prueba también con ping (administrador)"),
            ("max_high", limit(session.max_high), "con --plain, falla si hay más peligros"),
            ("max_medium", limit(session.max_medium), "con --plain, falla si hay más por revisar"),
        ]
        box_title(a, "Ajustes")
        for k, v, d in rows:
            print(f"  {pad(c(a, 'b_cyan', k), 14)} {pad(c(a, 'white', v), 18)} {a.gray}{d}{a.reset}")
        print(f"\n  {a.gray}para cambiar uno: set port_range 22,80,443{a.reset}\n")
        return
    if len(args) < 2:
        error(a, "se escribe: set <ajuste> <valor>")
        return
    try:
        ok(a, apply_set(session, args[0], args[1]))
    except ValueError as exc:
        error(a, str(exc))


def cmd_hosts(session: Session, args: list[str]) -> None:
    a = session.ansi
    target = args[0] if args else session.aim()
    if validate_target(a, target) is None:
        return
    if args and "/" in target:
        session.target = target
    scan_hosts(session, target)
    print_hosts_table(session, session.last_hosts)
    if session.last_hosts:
        info(a, f"{count(len(session.last_hosts), 'aparato', 'aparatos')} en {session.last_elapsed:.0f} s. "
                f"Ahora «ports» mira qué tienen abierto")


def cmd_ports(session: Session, args: list[str]) -> None:
    a = session.ansi
    target, spec = split_target_and_ports(args)
    target = target or session.aim()
    if validate_target(a, target) is None:
        return
    try:
        port_list = parse_ports(spec or session.port_range)
    except ValueError as exc:
        error(a, str(exc))
        return
    if spec:
        session.port_range = spec
    if "/" in target:
        session.target = target   # mirar una red la convierte en el objetivo
    results = scan_ports(session, target, port_list)
    if not results:
        warn(a, "no hay aparatos que mirar")
        return
    print_ports_table(session, results)
    opened = sum(len(v) for v in results.values())
    rows = collect_findings(session)
    high = sum(1 for f in rows if f["level"] == "high")
    info(a, f"{count(opened, 'puerto abierto', 'puertos abiertos')} en "
            f"{count(len(results), 'aparato', 'aparatos')}: {counts_text(a, high, len(rows) - high)}")
    if rows:
        info(a, "«risks» te dice cómo arreglarlo")


def cmd_udp(session: Session, args: list[str]) -> None:
    a = session.ansi
    target, spec = split_target_and_ports(args)
    target = target or session.aim()
    if validate_target(a, target) is None:
        return
    spec = spec or session.udp_range
    try:
        port_list = TOP_UDP_PORTS if spec in ("top", "top100", "default", "") else parse_ports(spec)
    except ValueError as exc:
        error(a, str(exc))
        return
    session.udp_range = spec
    if len(port_list) > 5000:
        warn(a, "mirar todos los puertos UDP es muy lento")
    if "/" in target:
        session.target = target
    results = scan_udp(session, target, port_list)
    if not results:
        warn(a, "no hay aparatos que mirar")
        return
    print_ports_table(session, results, proto="udp")
    silent = sum(1 for lst in results.values() for r in lst if r.state == "open|filtered")
    if silent:
        info(a, f"{count(silent, 'puerto no ha dicho', 'puertos no han dicho')} nada: puede que estén "
                f"abiertos, pero no cuentan")


def cmd_fingerprint(session: Session, args: list[str]) -> None:
    a = session.ansi
    fp_cls, _ = _get_fingerprinter_class()
    if fp_cls is None:
        error(a, "falta aiohttp para reconocer webs. Instálalo con: pip install aiohttp")
        return
    if args:
        target, spec = split_target_and_ports(args)
        target = target or session.aim()
        if validate_target(a, target) is None:
            return
        try:
            plist = parse_ports(spec) if spec else (
                [p for p in parse_ports(session.port_range) if p in HTTP_FP_PORTS] or list(FP_DISCOVERY_PORTS))
        except ValueError as exc:
            error(a, str(exc))
            return
        targets = [(h, p) for h in _live_ips(session, target) for p in plist]
    else:
        targets = web_targets(session)
        if not targets:
            targets = [(h.ip, p) for h in session.last_hosts for p in FP_DISCOVERY_PORTS]
    if not targets:
        error(a, "aún no hay webs que mirar. Escribe antes «ports»")
        return
    if len(targets) > FP_MAX_TARGETS:
        warn(a, f"son {len(targets)} webs: miro las {FP_MAX_TARGETS} primeras")
    info(a, f"preguntando a {count(min(len(targets), FP_MAX_TARGETS), 'web', 'webs')}…")
    results = scan_web(session, targets)
    known = [r for r in results if not r.error]
    box_title(a, f"Webs ({len(known)})")
    for r in sorted(known, key=lambda x: (_ip_sort_key(x.target), x.port)):
        sure = a.b_green if r.confidence_score >= 60 else (a.yellow if r.confidence_score >= 30 else a.gray)
        print(f"  {r.target + ':' + str(r.port):<22} {_cut(r.service or 'web', 24):<25}"
              f"{sure}{r.confidence_score:>3} %{a.reset}  {a.gray}{_cut(r.title or r.server_header or '', 24)}{a.reset}")
    print()
    if len(results) > len(known):
        info(a, f"{count(len(results) - len(known), 'no ha contestado', 'no han contestado')} como una web")


def cmd_all(session: Session, args: list[str]) -> None:
    """Todo seguido: aparatos, puertos, webs y riesgos."""
    a = session.ansi
    cmd_hosts(session, args[:1])
    if not session.last_hosts:
        return
    cmd_ports(session, [])
    if web_targets(session) and _get_fingerprinter_class()[0] is not None:
        cmd_fingerprint(session, [])
    cmd_risks(session, [])
    info(a, "«save» guarda el informe")


def _ip_sort_key(ip: str) -> tuple:
    """Orden numérico (10.0.0.2 antes que 10.0.0.10); los textos, detrás."""
    try:
        return (0, int(ipaddress.ip_address(ip)), "")
    except ValueError:
        return (1, 0, ip)


def evaluate_risk_gate(session: Session) -> list[str]:
    """Qué límites se han pasado (max_high, max_medium)."""
    if session.max_high is None and session.max_medium is None:
        return []
    findings = collect_findings(session)
    high = sum(1 for f in findings if f["level"] == "high")
    med = len(findings) - high
    breaches: list[str] = []
    if session.max_high is not None and high > session.max_high:
        breaches.append(f"peligros: {high}, y el límite es {session.max_high}")
    if session.max_medium is not None and med > session.max_medium:
        breaches.append(f"por revisar: {med}, y el límite es {session.max_medium}")
    return breaches


def collect_findings(session: Session) -> list[dict]:
    """Todo lo que conviene arreglar del último escaneo (TCP, UDP y webs):
    primero lo peligroso y luego por IP y puerto."""
    rows: list[dict] = []
    for ip, ports in session.last_results.items():
        for p in ports:
            if p.risk_level:
                rows.append({"ip": ip, "port": p.port, "proto": "tcp",
                             "service": p.service, "level": p.risk_level, "tag": p.risk,
                             "detail": p.banner,
                             "reason": RISK_PORTS[p.port][2] if p.port in RISK_PORTS else "",
                             "fix": fix_for(p.risk)})
    for ip, lst in session.last_udp.items():
        for r in lst:
            if r.risk_level and r.state == "open":
                rows.append({"ip": ip, "port": r.port, "proto": "udp",
                             "service": r.service, "level": r.risk_level, "tag": r.risk,
                             "detail": r.response,
                             "reason": UDP_RISK[r.port][2] if r.port in UDP_RISK else "",
                             "fix": fix_for(r.risk)})
    for key, fp in session.last_fingerprints.items():
        hit = match_web_finding(fp if isinstance(fp, dict) else {})
        if hit:
            level, tag, reason = hit
            ip, port = key.rsplit(":", 1)
            rows.append({"ip": ip, "port": int(port), "proto": "tcp",
                         "service": fp.get("service", "http"), "level": level, "tag": tag,
                         "detail": fp.get("title") or fp.get("server_header") or "",
                         "reason": reason, "fix": fix_for(tag)})
    rows.sort(key=lambda x: (0 if x["level"] == "high" else 1,
                             _ip_sort_key(x["ip"]), x["port"]))
    return rows


RISK_FILTERS = ("all", "high", "medium")
_FILTER_WORDS = {"todo": "all", "todos": "all", "peligro": "high", "peligros": "high", "revisar": "medium"}


def write_risks_markdown(session: Session, path: str, flt: str = "all") -> int:
    """Informe para leer o pegar en un ticket; devuelve cuántos riesgos lleva."""
    everything = collect_findings(session)
    high = sum(1 for f in everything if f["level"] == "high")
    findings = everything if flt == "all" else [f for f in everything if f["level"] == flt]
    lines: list[str] = [
        "# Informe de NetSpectre",
        "",
        f"- **Fecha:** {time.strftime('%Y-%m-%d %H:%M')}",
        f"- **Red:** {session.aim()}",
        f"- **Resultado:** {count(high, 'peligro', 'peligros')} y {len(everything) - high} por revisar",
        "",
    ]
    for f in findings:
        lines.append(f"## {SPANISH_LEVEL[f['level']]}: {plain_name(f['port'], f['service'])} en {f['ip']}")
        lines.append("")
        lines.append(f"- **Puerto:** {f['port']}/{f['proto']} ({f['service']})")
        if f["reason"]:
            lines.append(f"- **Por qué:** {f['reason']}")
        if f["fix"]:
            lines.append(f"- **Cómo arreglarlo:** {f['fix']}")
        if f["detail"]:
            lines.append(f"- **Lo que ha contestado:** `{f['detail'].replace('`', chr(39))}`")
        lines.append("- [ ] Arreglado")
        lines.append("")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    except OSError as exc:
        raise ValueError(f"no he podido escribir {path!r}: {exc}") from None
    return len(findings)


def csv_cell(text: object) -> str:
    """Lo que contesta un aparato puede empezar por '=': que Excel no lo ejecute."""
    value = str(text)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def write_risks_csv(session: Session, path: str, flt: str = "all") -> int:
    """Hoja de cálculo; devuelve cuántas filas lleva. Las columnas no cambian de nombre."""
    everything = collect_findings(session)
    findings = everything if flt == "all" else [f for f in everything if f["level"] == flt]
    try:
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["severity", "ip", "port", "proto", "service", "tag",
                        "reason", "fix", "evidence"])
            for f in findings:
                w.writerow([f["level"].upper(), f["ip"], f["port"], f["proto"],
                            csv_cell(f["service"]), f["tag"], f["reason"], f["fix"], csv_cell(f["detail"])])
    except OSError as exc:
        raise ValueError(f"no he podido escribir {path!r}: {exc}") from None
    return len(findings)


def cmd_risks(session: Session, args: list[str]) -> None:
    """risks [all|high|medium] o risks md|csv [filtro] [archivo]."""
    a = session.ansi
    args = [_FILTER_WORDS.get(x.lower(), x) for x in args]
    if not (session.last_results or session.last_udp or session.last_fingerprints):
        warn(a, "aún no se ha mirado nada. Escribe «todo» para revisar la red entera")
        return

    if args and args[0].lower() in ("md", "csv"):
        fmt = args[0].lower()
        flt = next((x.lower() for x in args[1:] if x.lower() in RISK_FILTERS), "all")
        path = next((x for x in args[1:] if x.lower() not in RISK_FILTERS),
                    f"netspectre-risks-{time.strftime('%Y%m%d-%H%M%S')}.{fmt}")
        try:
            n = (write_risks_markdown if fmt == "md" else write_risks_csv)(session, path, flt)
        except ValueError as exc:
            error(a, str(exc))
            return
        ok(a, f"{count(n, 'riesgo guardado', 'riesgos guardados')} en {c(a, 'b_yellow', path)}")
        return

    flt = args[0].lower() if args else "all"
    if flt not in RISK_FILTERS:
        error(a, f"no entiendo {flt!r}. Puedes poner all, high, medium, md o csv")
        return
    findings = collect_findings(session)
    high = sum(1 for f in findings if f["level"] == "high")
    medium = len(findings) - high
    if flt != "all":
        findings = [f for f in findings if f["level"] == flt]
    box_title(a, "Qué arreglar")
    if not findings:
        ok(a, "no hay nada peligroso a la vista\n")
        return
    width, narrow = columns(), columns() < NARROW
    lead_in = " " * (2 if narrow else 11)
    for f in findings:
        name = _host_info(session, f["ip"])[0]
        print(f"  {pad(level_badge(a, f['level']), 8)} {c(a, 'white', plain_name(f['port'], f['service']))}"
              f"{chr(10) + lead_in if narrow else '  '}"
              f"{a.gray}{f['ip']}:{f['port']}/{f['proto']}{'  ' + name if name else ''}{a.reset}")
        for mark, text in (("", f["reason"]), ("→ ", f["fix"])):
            for i, line in enumerate(textwrap.wrap(text, max(24, min(width, 100) - len(lead_in) - 3))):
                lead = mark if i == 0 else " " * len(mark)
                print(f"{lead_in}{a.b_green if mark else a.gray}{lead}{line}{a.reset}")
        print()
    info(a, f"en total, {counts_text(a, high, medium)}")


# ============================================================
#  Perfiles guardados (~/.netspectre/profiles/*.json)
# ============================================================

PROFILE_KEYS = [
    "target", "port_range", "host_timeout", "port_timeout", "workers",
    "port_workers", "udp_timeout", "udp_workers", "udp_range", "ping_sweep",
    "max_high", "max_medium",
]


def profile_dir() -> str:
    d = os.path.join(os.path.expanduser("~"), ".netspectre", "profiles")
    os.makedirs(d, exist_ok=True)
    return d


def profile_path(name: str) -> str:
    return os.path.join(profile_dir(), f"{name}.json")


def valid_profile_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name))


def list_profiles() -> list[dict]:
    """Saved profiles as [{name, saved, values}] sorted by name."""
    out = []
    try:
        files = sorted(os.listdir(profile_dir()))
    except OSError:
        return out
    for fn in files:
        if not fn.endswith(".json"):
            continue
        path = os.path.join(profile_dir(), fn)
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            out.append({"name": fn[:-5], "saved": data.get("saved", ""),
                        "values": data.get("values", {}), "note": data.get("note", "")})
        except (OSError, ValueError):
            continue  # unreadable profile — skip rather than break the listing
    return out


def load_profile(session: Session, name: str) -> int:
    """Apply a saved profile to the session; returns applied key count."""
    path = profile_path(name)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise ValueError(f"no hay ningún perfil {name!r}") from None
    except (OSError, ValueError) as exc:
        raise ValueError(f"no he podido leer el perfil {name!r}: {exc}") from None
    values = data.get("values", {})
    applied = 0
    errors: list[str] = []
    for key in PROFILE_KEYS:
        if key not in values:
            continue
        raw = values[key]
        if key == "ping_sweep":
            raw = "on" if raw else "off"
        if raw is None:
            raw = "off"          # e.g. max_high stored as null (gate disabled)
        if not isinstance(raw, str):
            raw = str(raw)
        try:
            apply_set(session, key, str(raw))
            applied += 1
        except ValueError as exc:
            errors.append(f"{key}: {exc}")
    if errors:  # partial loads are reported honestly
        warn(session.ansi, f"hay ajustes del perfil {name!r} que no valen: {'; '.join(errors)}")
    return applied


def save_profile(session: Session, name: str, note: str = "") -> None:
    values = {
        "target": session.target,
        "port_range": session.port_range,
        "host_timeout": session.host_timeout,
        "port_timeout": session.port_timeout,
        "workers": session.host_workers,
        "port_workers": session.port_workers,
        "udp_timeout": session.udp_timeout,
        "udp_workers": session.udp_workers,
        "udp_range": getattr(session, "udp_range", "top"),
        "ping_sweep": session.ping_sweep,
        "max_high": session.max_high,
        "max_medium": session.max_medium,
    }
    doc = {"tool": "NetSpectre", "version": __version__, "saved": time.strftime("%Y-%m-%d %H:%M:%S"),
           "note": note, "values": values}
    path = profile_path(name)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        raise ValueError(f"no he podido guardar el perfil {name!r}: {exc}") from None


def delete_profile(name: str) -> None:
    path = profile_path(name)
    if not os.path.isfile(path):
        raise ValueError(f"no hay ningún perfil {name!r}")
    try:
        os.remove(path)
    except OSError as exc:
        raise ValueError(f"no he podido borrar el perfil {name!r}: {exc}") from None


def print_profile_row(ansi: Ansi, name: str, saved: str, values: dict) -> None:
    extras = []
    if values.get("port_range", "top100") != "top100":
        extras.append(f"puertos {values['port_range']}")
    if values.get("udp_range", "top") not in ("top", None):
        extras.append(f"udp {values['udp_range']}")
    print(f"  {pad(c(ansi, 'b_cyan', name), 18)} {values.get('target') or 'tu red':<20} "
          f"{ansi.gray}{saved}  {'  '.join(extras)}{ansi.reset}")


def cmd_profile(session: Session, args: list[str]) -> None:
    """profile save|load|list|show|delete [nombre] [nota]: guarda los ajustes."""
    a = session.ansi
    sub = args[0].lower() if args else "list"
    name = args[1] if len(args) > 1 else ""
    note = " ".join(args[2:])

    if sub in ("list", "ls", ""):
        profiles = list_profiles()
        box_title(a, f"Perfiles guardados ({len(profiles)})")
        for p in profiles:
            print_profile_row(a, p["name"], p["saved"], p["values"])
        print(f"  {a.gray}para guardar los ajustes de ahora: profile save casa{a.reset}\n")
        return
    if not name:
        error(a, f"se escribe: profile {sub} <nombre>")
        return
    if not valid_profile_name(name):
        error(a, "el nombre solo puede llevar letras, números, «.», «_» y «-»")
        return
    try:
        if sub in ("save", "store", "create"):
            save_profile(session, name, note)
            ok(a, f"perfil {c(a, 'b_yellow', name)} guardado")
        elif sub in ("load", "restore", "use"):
            load_profile(session, name)
            session.profile_name = name
            ok(a, f"perfil {c(a, 'b_yellow', name)} cargado: {session.aim()}")
        elif sub in ("show", "view", "cat"):
            p = {x["name"]: x for x in list_profiles()}.get(name)
            if p is None:
                raise ValueError(f"no hay ningún perfil {name!r}")
            box_title(a, f"Perfil {name}")
            if p.get("note"):
                print(f"  {a.gray}{p['note']}{a.reset}")
            for key in PROFILE_KEYS:
                if key in p["values"]:
                    v = p["values"][key]
                    v = {True: "sí", False: "no", None: "sin límite"}.get(v, v) if not isinstance(v, (int, float)) \
                        or isinstance(v, bool) else v
                    print(f"  {pad(c(a, 'b_cyan', key), 14)} {v}")
            print()
        elif sub in ("delete", "del", "rm", "remove"):
            delete_profile(name)
            ok(a, f"perfil {c(a, 'b_yellow', name)} borrado")
        else:
            raise ValueError(f"no entiendo {sub!r}. Puedes poner save, load, list, show o delete")
    except ValueError as exc:
        error(a, str(exc))


def cmd_osint(session: Session, args: list[str]) -> None:
    """Este equipo y los vecinos que ya conoce, sin escanear nada."""
    a = session.ansi
    box_title(a, "Este equipo")
    for key, value in (("nombre", socket.gethostname()), ("dirección", session.me),
                       ("router", session.gateway or "no se sabe"), ("redes", ", ".join(local_subnets())),
                       ("sistema", platform.platform())):
        print(f"  {pad(c(a, 'b_cyan', key), 14)} {value}")
    arp = arp_table()
    box_title(a, f"Vecinos que ya conoce ({len(arp)})")
    for ip, (mac, vendor) in sorted(arp.items(), key=lambda kv: _ip_sort_key(kv[0])):
        print(f"  {ip:<16} {a.gray}{mac}{a.reset}  {vendor}")
    print()


def cmd_status(session: Session, args: list[str]) -> None:
    a = session.ansi
    findings = collect_findings(session)
    high = sum(1 for f in findings if f["level"] == "high")
    tcp = sum(len(p) for p in session.last_results.values())
    udp = sum(1 for lst in session.last_udp.values() for r in lst if r.state == "open")
    limit = lambda n: "sin límite" if n is None else f"como mucho {n}"  # noqa: E731
    box_title(a, "Estado")
    rows = [
        ("objetivo", session.aim()),
        ("aparatos", str(len(session.last_hosts))),
        ("puertos", f"{tcp} por TCP y {udp} por UDP"),
        ("webs", str(len(session.last_fingerprints))),
        ("riesgos", f"{count(high, 'peligro', 'peligros')} y {len(findings) - high} por revisar"),
        ("límites", f"peligros {limit(session.max_high)}, por revisar {limit(session.max_medium)}"),
        ("perfil", session.profile_name or "ninguno"),
        ("registro", session.log_path or "apagado"),
        ("abierto", session.uptime()),
    ]
    for k, v in rows:
        print(f"  {pad(c(a, 'b_cyan', k), 12)} {v}")
    print()


def cmd_history(session: Session, args: list[str]) -> None:
    a = session.ansi
    box_title(a, "Lo que has escrito")
    for i, line in enumerate(session.history[-30:], start=max(1, len(session.history) - 29)):
        print(f"  {a.gray}{i:>4}{a.reset}  {line}")
    print()


def build_report(session: Session) -> dict:
    """El informe en JSON. Los nombres de los campos no cambian: hay scripts que los leen."""
    findings = collect_findings(session)
    return {
        "tool": "NetSpectre",
        "version": __version__,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "target": session.aim(),
        "hosts": [h.to_dict() for h in session.last_hosts],
        "open_ports": {ip: [p.__dict__ for p in ports] for ip, ports in session.last_results.items()},
        "udp": {ip: [r.__dict__ for r in lst] for ip, lst in session.last_udp.items()},
        "fingerprints": dict(session.last_fingerprints),
        "risk_summary": {
            "high": sum(1 for f in findings if f["level"] == "high"),
            "medium": sum(1 for f in findings if f["level"] == "medium"),
            "findings": findings,
        },
    }


def cmd_save(session: Session, args: list[str]) -> None:
    a = session.ansi
    if not (session.last_hosts or session.last_results or session.last_udp or session.last_fingerprints):
        warn(a, "aún no hay nada que guardar. Escribe «todo» para revisar la red entera")
        return
    path = args[0] if args else f"netspectre-report-{time.strftime('%Y%m%d-%H%M%S')}.json"
    kind = path.rsplit(".", 1)[-1].lower()
    if kind in ("md", "csv"):
        cmd_risks(session, [kind, path])
        return
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(build_report(session), fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        error(a, f"no he podido escribir {path!r}: {exc}")
        return
    ok(a, f"informe guardado en {c(a, 'b_yellow', path)}")


def cmd_clear(session: Session, args: list[str]) -> None:
    sys.stdout.write("\033[2J\033[H" if session.color else "\n" * 50)
    sys.stdout.flush()


def cmd_panel(session: Session, args: list[str]) -> None:
    """Abre el panel del navegador con los ajustes de ahora."""
    import panel
    panel.serve(session)


def cmd_exit(session: Session, args: list[str]) -> None:
    print(f"\n  {session.ansi.gray}Hasta luego.{session.ansi.reset}\n")
    session.quit = True


COMMANDS: dict[str, Command] = {}
_UNIQUE: list[Command] = []


def _register() -> None:
    def add(name, helptext, usage, fn, aliases=(), group="buscar"):
        cmd = Command(name, helptext, usage, fn, aliases, group)
        _UNIQUE.append(cmd)
        for key in (name, *aliases):
            COMMANDS[key] = cmd

    add("todo", "revisa la red entera, de principio a fin", "todo [red|ip]", cmd_all, ("all", "escanear"))
    add("hosts", "busca los aparatos encendidos", "hosts [red|ip]", cmd_hosts, ("aparatos", "scan", "sweep"))
    add("ports", "mira qué puertos tienen abiertos", "ports [red|ip] [top100|all|22,80|1000-2000]", cmd_ports,
        ("puertos", "portscan", "audit"))
    add("udp", "lo mismo, con los puertos UDP", "udp [red|ip] [top|all|53,123]", cmd_udp, ("udpscan",))
    add("fingerprint", "averigua qué hay detrás de cada web", "fingerprint [red|ip] [puertos]", cmd_fingerprint,
        ("webs", "fp"))
    add("risks", "qué es peligroso y cómo se arregla", "risks [high|medium] | risks md|csv [archivo]", cmd_risks,
        ("riesgos", "risk", "vulns"))
    add("osint", "este equipo y los vecinos que ya conoce", "osint", cmd_osint, ("vecinos", "arp"))
    add("set", "ver o cambiar los ajustes", "set [ajuste] [valor]", cmd_set, ("ajustes", "config"), "ajustes")
    add("profile", "guardar los ajustes para otro día", "profile save|load|list|show|delete [nombre]", cmd_profile,
        ("perfil", "profiles", "pf"), "ajustes")
    add("save", "guarda el informe (.json, .md o .csv)", "save [archivo]", cmd_save,
        ("guardar", "report", "export"), "guardar")
    add("status", "qué se ha encontrado hasta ahora", "status", cmd_status, ("estado", "st", "info"), "guardar")
    add("panel", "abre el panel en el navegador", "panel", cmd_panel, (), "otros")
    add("history", "lo que has escrito", "history", cmd_history, ("historial", "hist"), "otros")
    add("clear", "limpia la pantalla", "clear", cmd_clear, ("limpiar", "cls"), "otros")
    add("help", "esta ayuda", "help [comando]", cmd_help, ("ayuda", "?", "h"), "otros")
    add("exit", "salir", "exit", cmd_exit, ("salir", "quit", "q"), "otros")


_register()


# ============================================================
#  Consola
# ============================================================

def tokenize(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=not _IS_WIN)   # en Windows, C:\ruta lleva barras de verdad
    except ValueError:
        return line.split()


def handler_sigint(signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def repl(session: Session) -> None:
    a = session.ansi
    signal.signal(signal.SIGINT, handler_sigint)
    history_file = os.path.join(os.path.expanduser("~"), ".netspectre_history")
    try:  # historial y tabulador, si el sistema trae readline
        import readline
        try:
            readline.read_history_file(history_file)
        except OSError:
            pass
        readline.set_completer(
            lambda text, i: ([f"{k} " for k in sorted(COMMANDS) if k.startswith(text)] + [None])[i])
        readline.parse_and_bind("tab: complete")
    except ImportError:
        readline = None  # type: ignore[assignment]

    print(f"  Escribe {c(a, 'b_cyan', 'todo')} para revisar {c(a, 'white', session.aim())} entera, "
          f"o {c(a, 'b_cyan', 'help')} para ver los comandos.\n")

    while not session.quit:
        try:
            line = input(session.prompt()).strip()
        except (EOFError, KeyboardInterrupt):
            cmd_exit(session, [])
            break
        if not line:
            continue
        session.history.append(line)
        parts = tokenize(line)
        cmd = COMMANDS.get(parts[0].lower())
        if not cmd:
            unknown_command(session, parts[0])
            continue
        session.stop.clear()
        try:
            cmd.run(session, [p.strip("\"'") for p in parts[1:]])
        except KeyboardInterrupt:
            print()
            warn(a, "parado. Lo que ya se había encontrado sigue guardado")
        except Exception as exc:  # noqa: BLE001 - la consola no se cae nunca
            error(a, f"algo ha fallado en «{parts[0]}»: {exc}")

    if readline:
        try:
            readline.write_history_file(history_file)
        except OSError:
            pass


def main() -> int:
    """Por aquí se entra (también con el comando 'netspectre' de pip)."""
    _fix_output_encoding()
    try:
        return _main()
    except BrokenPipeError:
        # la salida iba a algo que ha dejado de leer (head, grep -q…): se sale sin ruido
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 1


def _main() -> int:
    parser = argparse.ArgumentParser(
        prog="netspectre",
        description="Mira qué aparatos hay en tu red, qué tienen abierto y cómo cerrarlo. "
                    "Sin opciones abre un panel en el navegador.",
        epilog="Úsalo solo en redes tuyas o con permiso.",
    )
    parser.add_argument("-c", "--console", "--consola", action="store_true", help="abre la consola en vez del panel")
    parser.add_argument("-t", "--target", help="la red o la IP que se mira, como 192.168.1.0/24")
    parser.add_argument("-p", "--profile", metavar="NOMBRE", help="empieza con un perfil guardado")
    parser.add_argument("--ports", metavar="PUERTOS", help="top100, all, 22,80,443 o 1000-2000 (por defecto, top100)")
    parser.add_argument("--udp", metavar="PUERTOS", nargs="?", const="top", default=None,
                        help="mira también UDP: top, all o 53,123,161")
    parser.add_argument("--plain", action="store_true", help="sin preguntar nada: escanea, lo cuenta y sale")
    parser.add_argument("--json", action="store_true", help="con --plain: el informe en JSON por la salida normal")
    parser.add_argument("--max-high", type=int, default=None, metavar="N",
                        help="con --plain: sale con error si hay más de N peligros")
    parser.add_argument("--max-medium", type=int, default=None, metavar="N",
                        help="con --plain: sale con error si hay más de N por revisar")
    parser.add_argument("--no-browser", action="store_true", help="enciende el panel sin abrir el navegador")
    parser.add_argument("--fuera", "--tailscale", dest="fuera", action="store_true",
                        help="abre el panel para verlo desde el móvil por Tailscale (enseña un QR)")
    parser.add_argument("--no-color", action="store_true", help="sin colores")
    parser.add_argument("--log", metavar="ARCHIVO", help="va apuntando lo que encuentra")
    parser.add_argument("-V", "--version", action="version", version=f"NetSpectre {__version__}")
    args = parser.parse_args()

    if args.json and not args.plain:
        parser.error("--json necesita --plain")

    color = sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None
    ansi = Ansi(color)
    session = Session(ansi, color, ping=False)
    if args.profile:
        try:
            load_profile(session, args.profile)
            session.profile_name = args.profile
        except ValueError as exc:
            error(ansi, str(exc))
    for spec, flag, attr in ((args.ports, "--ports", "port_range"), (args.udp, "--udp", "udp_range")):
        if spec is None:
            continue
        try:
            parse_ports(spec)
        except ValueError as exc:
            parser.error(f"{flag}: {exc}")
        setattr(session, attr, spec)   # lo que se escribe manda sobre el perfil
    if args.target:
        try:
            apply_set(session, "target", args.target)
        except ValueError as exc:
            parser.error(f"--target: {exc}")
    for flag, attr in ((args.max_high, "max_high"), (args.max_medium, "max_medium")):
        if flag is not None:
            if flag < 0:
                parser.error(f"--{attr.replace('_', '-')} tiene que ser 0 o más")
            setattr(session, attr, flag)
    session.log_path = args.log or ""

    if args.plain:
        return run_plain(session, args)

    if args.console:
        draw_banner(ansi)
        repl(session)
        return 0
    if args.fuera:
        ip = tailscale_ip()
        if not ip:
            error(ansi, "No veo Tailscale encendido en este equipo.")
            info(ansi, "Ábrelo (o instálalo desde tailscale.com) y vuelve a intentarlo.")
            return 1
        import panel
        draw_banner(ansi)
        return panel.serve(session, open_browser=False, host=ip)
    # Sin opciones se abre el panel. Por SSH o con los comandos por tubería no hay
    # navegador delante: ahí sale la consola de siempre.
    if not sys.stdin.isatty() or os.environ.get("SSH_CONNECTION"):
        draw_banner(ansi)
        repl(session)
        return 0
    import panel
    draw_banner(ansi)
    return panel.serve(session, open_browser=not args.no_browser)


def run_plain(session: Session, args: argparse.Namespace) -> int:
    """Modo para scripts y CI: escanea, lo cuenta y sale con 0, 1 o 130."""
    ansi, real_stdout = session.ansi, sys.stdout
    if args.json:
        sys.stdout = sys.stderr  # por la salida normal solo va el JSON
    try:
        target = session.aim()
        try:
            cmd_hosts(session, [target])
            cmd_ports(session, [target])
            if args.udp is not None:
                cmd_udp(session, [target, args.udp])
        except KeyboardInterrupt:
            print()
            warn(ansi, "parado")
            return 130
        breaches = evaluate_risk_gate(session)
        if args.json:
            json.dump(build_report(session), real_stdout, indent=2, ensure_ascii=False)
            real_stdout.write("\n")
            real_stdout.flush()
        for b in breaches:
            error(ansi, f"no pasa: {b}")
        if breaches:
            return 1
        if session.max_high is not None or session.max_medium is not None:
            ok(ansi, "pasa: los riesgos están dentro de los límites")
        return 0
    finally:
        sys.stdout = real_stdout


if __name__ == "__main__":
    # el panel importa este módulo por su nombre: así solo hay una copia en marcha
    from netspectre import main as _start
    sys.exit(_start())
