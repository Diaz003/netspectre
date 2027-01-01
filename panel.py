# -*- coding: utf-8 -*-
"""El panel de NetSpectre: una página en el navegador que maneja el escáner.

La página es index.html, la misma que se ve de demo en GitHub. Este archivo la sirve
y contesta a sus tres preguntas: cómo va, empieza y para.

Por defecto solo escucha en 127.0.0.1, así que no se puede abrir desde otro equipo.
Con --fuera escucha en la dirección de Tailscale, para verlo desde el móvil; ahí solo
llegan tus propios aparatos de Tailscale. En los dos casos, lo mismo protege la API:
  * cada vez que se enciende crea una clave, y sin ella la API no contesta;
  * mira la cabecera Host, para que otra web no pueda colarse (DNS rebinding);
  * solo deja escanear redes privadas.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import netspectre as ns

HOST = "127.0.0.1"
DEFAULT_PORT = 8737
MAX_ADDRESSES = 4096
MAX_BODY = 4096
PAGES = {"/": "index.html", "/index.html": "index.html", "/guide.html": "guide.html"}


def check_network(text: str) -> ipaddress.IPv4Network:
    """La red que pide el panel, si se puede escanear; si no, ValueError con el motivo."""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ValueError("Eso no es una red. Escribe algo como 192.168.1.0/24.") from None
    if net.version != 4:
        raise ValueError("De momento solo se pueden mirar redes IPv4.")
    if not net.is_private:
        raise ValueError("Esa red es de internet, no tuya. El panel solo mira redes de casa o de la oficina.")
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError("Esa red es demasiado grande. Prueba con una que acabe en /24.")
    return net


def describe_port(ip: str, proto: str, port, fingerprints: dict) -> dict:
    """Un puerto abierto, con su nombre claro y lo que hay que arreglar."""
    catalog = ns.RISK_PORTS if proto == "tcp" else ns.UDP_RISK
    risks = []
    if port.risk_level and port.port in catalog:
        level, tag, reason = catalog[port.port]
        risks.append({"nivel": level, "motivo": reason, "arreglo": ns.fix_for(tag)})
    answer = port.banner if proto == "tcp" else ""
    fp = fingerprints.get(f"{ip}:{port.port}") if proto == "tcp" else None
    if isinstance(fp, dict) and not fp.get("error"):
        answer = " · ".join(x for x in (fp.get("service") or "", (fp.get("title") or "").strip()) if x) or answer
        hit = ns.match_web_finding(fp)
        if hit:
            level, tag, reason = hit
            risks.append({"nivel": level, "motivo": reason, "arreglo": ns.fix_for(tag)})
    return {"puerto": port.port, "proto": proto, "servicio": port.service,
            "nombre": ns.plain_name(port.port, port.service),
            "respuesta": "" if answer == "(tls)" else answer, "riesgos": risks}


def describe_host(host, ports: list, me: str, gateway: str, fingerprints: dict) -> dict:
    """Un aparato tal como lo enseña la página. 'ports' son parejas (proto, puerto)."""
    kind = ns.guess_kind(host.ip, host.hostname, host.vendor, [p.port for _, p in ports], gateway, me)
    rows = [describe_port(host.ip, proto, p, fingerprints)
            for proto, p in sorted(ports, key=lambda x: (x[0], x[1].port))]
    return {"ip": host.ip, "nombre": ns.display_name(host.ip, host.hostname, host.vendor, kind, me),
            "tipo": kind, "tipoNombre": ns.KIND_LABELS[kind], "marca": host.vendor, "mac": host.mac,
            "macPrivada": bool(host.mac) and ns.is_private_mac(host.mac), "puertos": rows}


class Panel:
    """Lleva un escaneo en su propio hilo y sabe contar cómo va."""

    def __init__(self, session) -> None:
        self.session = session
        session.ansi.quiet = True
        session.listener = self._heard
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.can_web = ns._get_fingerprinter_class()[0] is not None
        self.key = secrets.token_urlsafe(24)
        self.options = {"red": session.aim(), "puertos": session.port_range, "udp": False}
        self._reset("inicio")

    def _reset(self, phase: str) -> None:
        self.phase, self.done, self.total, self.error = phase, 0, 0, ""
        self.hosts: dict = {}
        self.ports: dict = {}
        self.started = time.time()
        self.seconds = 0.0

    # ---- lo que cuenta el motor mientras trabaja ----
    def _heard(self, kind: str, data: dict) -> None:
        with self.lock:
            if kind == "progress":
                self.done, self.total = data["done"], data["total"]
            elif kind == "host":
                self.hosts[data["host"].ip] = data["host"]
            elif kind == "port":
                self.ports.setdefault(data["ip"], []).append((data["proto"], data["port"]))

    def _enter(self, phase: str) -> None:
        with self.lock:
            self.phase, self.done, self.total = phase, 0, 0

    # ---- lo que pide la página ----
    def start(self, wanted: dict) -> None:
        net = check_network(str(wanted.get("red") or self.session.aim()))
        spec = str(wanted.get("puertos") or "top100")
        port_list = ns.parse_ports(spec)
        udp = bool(wanted.get("udp"))
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError("Ya hay un escaneo en marcha.")
            self._reset("equipos")
            self.options = {"red": str(net), "puertos": spec, "udp": udp}
            self.session.target, self.session.port_range = str(net), spec
            self.session.last_hosts, self.session.hosts_target = [], ""
            self.session.last_results, self.session.last_udp, self.session.last_fingerprints = {}, {}, {}
            self.session.stop.clear()
            self.thread = threading.Thread(target=self._work, args=(str(net), port_list, udp), daemon=True)
            self.thread.start()

    def stop(self) -> None:
        self.session.stop.set()

    def _work(self, net: str, port_list: list, udp: bool) -> None:
        s = self.session
        end = "fin"
        try:
            if ns.scan_hosts(s, net):
                self._enter("puertos")
                ns.scan_ports(s, net, port_list)
                if udp:
                    self._enter("udp")
                    ns.scan_udp(s, net, ns.TOP_UDP_PORTS)
                self._webs()
        except KeyboardInterrupt:
            end = "parado"
        except Exception as exc:  # noqa: BLE001 - se enseña en la página en vez de morir callado
            end, self.error = "error", str(exc)
        with self.lock:
            self.phase, self.seconds = end, time.time() - self.started

    def _webs(self) -> None:
        """Pregunta a cada web qué es, de ocho en ocho para poder parar."""
        targets = ns.web_targets(self.session)
        if not targets or not self.can_web:
            return
        self._enter("webs")
        for i in range(0, len(targets), 8):
            if self.session.stop.is_set():
                raise KeyboardInterrupt
            ns.scan_web(self.session, targets[i:i + 8])
            with self.lock:
                self.done, self.total = min(i + 8, len(targets)), len(targets)

    def view(self) -> dict:
        """Todo lo que necesita la página para pintarse."""
        s = self.session
        with self.lock:
            running = self.phase in ("equipos", "puertos", "udp", "webs")
            hosts = [describe_host(h, self.ports.get(ip, []), s.me, s.gateway, s.last_fingerprints)
                     for ip, h in sorted(self.hosts.items(), key=lambda kv: ns._ip_sort_key(kv[0]))]
            return {"fase": self.phase, "hecho": self.done, "total": self.total, "error": self.error,
                    "segundos": round(time.time() - self.started if running else self.seconds, 1),
                    "opciones": dict(self.options), "redes": self._networks(),
                    "webs": self.can_web,
                    "version": ns.__version__, "equipos": hosts}

    def _networks(self) -> list[str]:
        if not hasattr(self, "_nets"):
            self._nets = ns.local_subnets()
        return self._nets


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # En Windows, reutilizar la dirección dejaría que dos programas escucharan en el mismo puerto
    allow_reuse_address = os.name != "nt"
    panel: Panel


class Handler(BaseHTTPRequestHandler):
    server: Server
    protocol_version = "HTTP/1.1"
    server_version = "NetSpectre"
    sys_version = ""

    def log_message(self, *args) -> None:
        """Sin ruido en la ventana."""

    def _send(self, status: int, body: bytes, kind: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _own_address(self) -> bool:
        """Que hayan escrito nuestra dirección, no la de otra web que apunte aquí."""
        port = self.server.server_address[1]
        host = getattr(self.server, "public_host", HOST)
        allowed = {f"{host}:{port}"}
        if host == HOST:
            allowed.add(f"localhost:{port}")
        return self.headers.get("Host", "") in allowed

    def _has_key(self) -> bool:
        given = self.headers.get("X-NetSpectre", "").encode("utf-8", "replace")
        return hmac.compare_digest(given, self.server.panel.key.encode())

    def do_GET(self) -> None:
        if not self._own_address():
            self._json(403, {"error": "dirección no permitida"})
        elif self.path == "/api/estado":
            if self._has_key():
                self._json(200, self.server.panel.view())
            else:
                self._json(401, {"error": "falta la clave"})
        elif self.path.split("?")[0] in PAGES:
            self._page(PAGES[self.path.split("?")[0]])
        else:
            self._json(404, {"error": "no existe"})

    def do_POST(self) -> None:
        # primero se lee el cuerpo: si no, se quedaría en la conexión para la siguiente petición
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if not 0 <= size <= MAX_BODY:
            self.close_connection = True
            self._json(413, {"error": "petición demasiado grande"})
            return
        raw = self.rfile.read(size)
        if not self._own_address():
            self._json(403, {"error": "dirección no permitida"})
            return
        if not self._has_key():
            self._json(401, {"error": "falta la clave"})
            return
        panel = self.server.panel
        if self.path == "/api/parar":
            panel.stop()
        elif self.path == "/api/escanear":
            try:
                wanted = json.loads(raw or b"{}")
                if not isinstance(wanted, dict):
                    raise ValueError("petición no válida")
                panel.start(wanted)
            except ValueError as exc:
                text = "petición no válida" if isinstance(exc, json.JSONDecodeError) else str(exc)
                self._json(400, {"error": text[:1].upper() + text[1:]})
                return
        else:
            self._json(404, {"error": "no existe"})
            return
        self._json(200, panel.view())

    def _page(self, name: str) -> None:
        path = ns._data_file(name)
        if not path:
            self._send(404, f"Falta {name}. Descarga NetSpectre entero.".encode(), "text/plain; charset=utf-8")
            return
        with open(path, encoding="utf-8") as fh:
            html = fh.read()
        nonce = secrets.token_urlsafe(16)
        html = html.replace('data-modo="demo"', 'data-modo="real"').replace("<script>", f'<script nonce="{nonce}">')
        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", {
            "Content-Security-Policy":
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data: 'self'; "
                "font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


def make_server(session, port: int = DEFAULT_PORT, host: str = HOST) -> Server:
    """El servidor ya enlazado. Si el puerto está ocupado, coge uno libre."""
    try:
        server = Server((host, port), Handler)
    except OSError:
        server = Server((host, 0), Handler)
    server.public_host = host
    server.panel = Panel(session)
    return server


def serve(session, open_browser: bool = True, host: str = HOST) -> int:
    """Enciende el panel y se queda hasta Ctrl+C. Con host distinto de 127.0.0.1, enseña un QR."""
    a = session.ansi
    server = make_server(session, host=host)
    url = f"http://{host}:{server.server_address[1]}/#{server.panel.key}"
    if host != HOST:
        print(f"  {a.bold}Abre NetSpectre en el móvil.{a.reset} Con Tailscale encendido en el móvil,")
        print("  apunta la cámara a este código:\n")
        try:
            import qr
            print(qr.terminal(url))
            print()
        except Exception:  # noqa: BLE001 - si el QR fallara, queda la dirección de abajo
            pass
        print("  O escribe esta dirección en el navegador del móvil:\n")
        print(f"  {a.b_cyan}{url}{a.reset}\n")
        print(f"  {a.gray}Solo tus aparatos de Tailscale llegan aquí. Para cerrarlo, Ctrl+C.{a.reset}\n")
        open_browser = False
    else:
        print(f"  {a.bold}El panel está en tu navegador.{a.reset} Si no se ha abierto solo, entra aquí:\n")
        print(f"  {a.b_cyan}{url}{a.reset}\n")
        print(f"  {a.gray}Deja esta ventana abierta mientras lo uses. Para cerrarlo, Ctrl+C.{a.reset}\n")
    sys.stdout.flush()
    if open_browser:
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print(f"\n  {a.gray}Panel cerrado.{a.reset}\n")
    finally:
        session.stop.set()
        server.server_close()
        session.listener, a.quiet = None, False
    return 0
