"""El panel: que solo obedezca a quien debe y que cuente bien lo que encuentra.

Todo pasa en 127.0.0.1. Los aparatos y los puertos son de mentira.
"""

import http.client
import json
import threading
import time

import pytest

import netspectre as ns
import panel


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(ns, "default_gateway", lambda: "192.168.1.1")
    session = ns.Session(ns.Ansi(False), False, ping=False)
    session.target = "127.0.0.1"
    srv = panel.make_server(session, 0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield srv
    session.stop.set()
    srv.shutdown()
    srv.server_close()


def ask(srv, method, path, body=None, key=True, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
    headers = {"X-NetSpectre": srv.panel.key if key is True else str(key)} if key else {}
    if host:
        headers["Host"] = host
    conn.request(method, path, json.dumps(body) if body is not None else None, headers)
    res = conn.getresponse()
    data = res.read().decode("utf-8")
    conn.close()
    return res, data


# ---------------------------------------------------------------------------
# quién puede usarlo
# ---------------------------------------------------------------------------


def test_solo_escucha_en_este_ordenador(server):
    assert server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("key", [None, "", "otra"])
def test_sin_la_clave_no_contesta(server, key):
    assert ask(server, "GET", "/api/estado", key=key)[0].status == 401
    assert ask(server, "POST", "/api/escanear", {}, key=key)[0].status == 401
    assert ask(server, "POST", "/api/parar", {}, key=key)[0].status == 401


def test_otra_web_que_apunte_aqui_no_entra(server):
    for path in ("/", "/api/estado"):
        assert ask(server, "GET", path, host="malo.example")[0].status == 403


def test_desde_tailscale_solo_entra_su_direccion(server):
    server.public_host = "100.64.1.2"                 # como si escuchara en Tailscale
    port = server.server_address[1]
    assert server.public_host == "100.64.1.2"
    assert ask(server, "GET", "/", key=None, host=f"100.64.1.2:{port}")[0].status == 200
    for host in (f"localhost:{port}", f"127.0.0.1:{port}", "malo.example"):
        assert ask(server, "GET", "/", key=None, host=host)[0].status == 403


def test_tailscale_ip_coge_la_de_su_rango(monkeypatch):
    class Reply:
        stdout = "100.101.102.103\n"
    monkeypatch.setattr(ns.subprocess, "run", lambda *a, **k: Reply())
    assert ns.tailscale_ip() == "100.101.102.103"


def test_sin_tailscale_no_hay_direccion(monkeypatch):
    def boom(*a, **k):
        raise OSError("no está")
    monkeypatch.setattr(ns.subprocess, "run", boom)
    monkeypatch.setattr(ns.os.path, "exists", lambda p: False)
    monkeypatch.setattr(ns, "_own_ipv4s", lambda: ["192.168.1.5", "127.0.0.1"])
    assert ns.tailscale_ip() == ""


def test_la_pagina_no_lleva_la_clave_y_solo_ejecuta_lo_suyo(server):
    res, html = ask(server, "GET", "/", key=None)
    assert res.status == 200
    assert server.panel.key not in html
    assert 'data-modo="real"' in html
    nonce = html.split('<script nonce="')[1].split('"')[0]
    policy = res.headers["Content-Security-Policy"]
    assert f"'nonce-{nonce}'" in policy and "default-src 'none'" in policy
    assert "unsafe-inline" not in policy.split("script-src")[1].split(";")[0]


@pytest.mark.parametrize("path", ["/netspectre.py", "/../netspectre.py", "/marcas.txt", "/api/otra"])
def test_no_sirve_nada_mas(server, path):
    assert ask(server, "GET", path)[0].status == 404


def test_peticion_demasiado_grande(server):
    assert ask(server, "POST", "/api/escanear", {"red": "x" * 9000})[0].status == 413


# ---------------------------------------------------------------------------
# qué se puede escanear
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("net", ["8.8.8.8", "1.1.1.0/24", "10.0.0.0/8", "fe80::/64", "hola", "0.0.0.0/0"])
def test_redes_que_no_deja(server, net):
    res, data = ask(server, "POST", "/api/escanear", {"red": net})
    assert res.status == 400
    assert json.loads(data)["error"]
    assert server.panel.phase == "inicio"


@pytest.mark.parametrize("net", ["192.168.1.0/24", "10.1.2.3", "172.16.0.0/22", " 192.168.0.7/24 "])
def test_redes_que_si(net):
    assert panel.check_network(net).is_private


def test_puertos_mal_escritos(server):
    res, data = ask(server, "POST", "/api/escanear", {"red": "127.0.0.1", "puertos": "pepe"})
    assert res.status == 400 and "pepe" in data


# ---------------------------------------------------------------------------
# lo que cuenta
# ---------------------------------------------------------------------------


def wait_end(srv, seconds=20):
    limit = time.time() + seconds
    while time.time() < limit:
        view = json.loads(ask(srv, "GET", "/api/estado")[1])
        if view["fase"] in ("fin", "parado", "error"):
            return view
        time.sleep(0.05)
    raise AssertionError("no ha terminado")


def test_un_escaneo_entero(server, monkeypatch, capsys):
    def audit(ip, port, timeout):
        if port == 6379:
            return ns.PortResult(port, "open", "redis", "<b>hola</b>", "redis", "high")
        return ns.PortResult(port, "closed", "")

    monkeypatch.setattr(ns, "audit_port", audit)
    monkeypatch.setattr(ns, "tcp_alive", lambda *a: True)
    monkeypatch.setattr(ns, "resolve_ptr", lambda ip, timeout=0.4: "nas.local")
    assert ask(server, "POST", "/api/escanear", {"red": "127.0.0.1", "puertos": "22,6379"})[0].status == 200
    view = wait_end(server)
    assert view["fase"] == "fin"
    (host,) = view["equipos"]
    assert (host["ip"], host["nombre"], host["tipo"]) == ("127.0.0.1", "nas", "servidor")
    (port,) = host["puertos"]
    assert port["puerto"] == 6379 and port["nombre"] == "Base de datos Redis"
    assert port["riesgos"][0]["nivel"] == "high" and "requirepass" in port["riesgos"][0]["arreglo"]
    assert capsys.readouterr().out == ""      # la ventana no se llena de mensajes


def test_parar_a_medias(server, monkeypatch):
    def slow(ip, port, timeout):
        time.sleep(0.02)
        return ns.PortResult(port, "closed", "")

    monkeypatch.setattr(ns, "audit_port", slow)
    monkeypatch.setattr(ns, "tcp_alive", lambda *a: True)
    ask(server, "POST", "/api/escanear", {"red": "127.0.0.1", "puertos": "1-20000"})
    time.sleep(0.3)
    assert ask(server, "POST", "/api/escanear", {"red": "127.0.0.1"})[0].status == 400   # de uno en uno
    ask(server, "POST", "/api/parar", {})
    assert wait_end(server)["fase"] == "parado"


def test_si_el_motor_falla_se_ve_en_la_pagina(server, monkeypatch):
    def broken(session, target):
        raise OSError("sin red")

    monkeypatch.setattr(ns, "scan_hosts", broken)
    ask(server, "POST", "/api/escanear", {"red": "127.0.0.1"})
    view = wait_end(server)
    assert view["fase"] == "error" and "sin red" in view["error"]


# ---------------------------------------------------------------------------
# qué es cada aparato
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("hostname,vendor,ports,kind", [
    ("iPhone-de-Ana", "", [], "movil"),
    ("", "", [62078], "movil"),
    ("", "Epson", [], "impresora"),
    ("", "", [9100, 80], "impresora"),
    ("nas.local", "", [445], "servidor"),
    ("", "Raspberry Pi", [22], "placa"),
    ("", "Nintendo", [], "consola"),
    ("", "Espressif", [], "hogar"),
    ("", "", [554], "camara"),
    ("", "", [3389], "ordenador"),
    ("", "", [80], "aparato"),
])
def test_que_parece_cada_aparato(hostname, vendor, ports, kind):
    assert ns.guess_kind("192.168.1.9", hostname, vendor, ports) == kind


def test_el_router_y_este_equipo_ganan_a_las_pistas():
    assert ns.guess_kind("192.168.1.1", "iphone", "", [], gateway="192.168.1.1") == "router"
    assert ns.guess_kind("192.168.1.5", "", "Epson", [], me="192.168.1.5") == "ordenador"


def test_cada_tipo_tiene_nombre_y_dibujo():
    page = open(ns._data_file("index.html"), encoding="utf-8").read()
    drawings = page.split("const APARATOS = {")[1].split("};")[0]
    for kind in ns.KIND_LABELS:
        assert f"\n{kind}: `" in drawings, kind


def test_cada_puerto_y_cada_riesgo_se_explican():
    for port in [*ns.TOP_PORTS, *ns.TOP_UDP_PORTS]:
        assert ns.plain_name(port, ns.SERVICE_HINTS.get(port) or ns.UDP_SERVICES.get(port, "")) != "", port
    for level, tag, reason in [*ns.RISK_PORTS.values(), *ns.UDP_RISK.values()]:
        assert level in ("high", "medium") and reason and ns.fix_for(tag), tag


def test_marcas():
    assert ns.vendor_of("dc-a6-32-00-00-01") == "Raspberry Pi"
    assert ns.vendor_of("00:1e:52:00:00:01") == "Apple"       # antes decía Espressif
    assert ns.vendor_of("") == ""
    assert ns.is_private_mac("D2:8A:11:3C:77:05") and not ns.is_private_mac("DC:A6:32:00:00:01")


def test_el_csv_no_ejecuta_nada_en_excel():
    assert ns.csv_cell("=cmd|calc") == "'=cmd|calc"
    assert ns.csv_cell("nginx") == "nginx"


# ---------------------------------------------------------------------------
# cómo se abre
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("argv,tty,ssh,opens", [
    ([], True, "", "panel"), (["--console"], True, "", "consola"), (["--consola"], True, "", "consola"),
    ([], False, "", "consola"), ([], True, "10.0.0.1 1 2 3", "consola"),
])
def test_que_se_abre(monkeypatch, argv, tty, ssh, opens):
    opened = []
    monkeypatch.setattr(ns.sys, "argv", ["netspectre", *argv])
    monkeypatch.setattr(ns.sys, "stdin", type("T", (), {"isatty": lambda self: tty})())
    monkeypatch.setenv("SSH_CONNECTION", ssh)
    monkeypatch.setattr(ns, "repl", lambda session: opened.append("consola"))
    monkeypatch.setattr(panel, "serve", lambda session, open_browser=True: opened.append("panel") or 0)
    assert ns._main() == 0
    assert opened == [opens]
