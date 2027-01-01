"""El código QR hecho a mano: que salga bien y que se pueda volver a leer.

Sin librerías de fuera: se comprueba leyendo el propio dibujo y con unas huellas
(sha256) fijas, hechas de una versión ya verificada con un lector de verdad.
"""

import hashlib

import pytest

import qr


def read_single_block(text):
    """Vuelve a leer el QR en el mismo orden en que se escribe (solo 1 bloque)."""
    raw = text.encode("utf-8")
    ver = qr._choose_version(len(raw))
    assert len(qr.BLOCKS[ver]) == 1 and qr.BLOCKS[ver][0][0] == 1, "solo para versiones de un bloque"
    mat, res, size = qr._base_matrix(ver)
    qr._place_data(mat, res, qr._interleave(qr._encode_data(raw, ver), ver))
    bits = []
    col, up = size - 1, True
    while col > 0:
        if col == 6:
            col -= 1
        for r in (range(size - 1, -1, -1) if up else range(size)):
            for c in (col, col - 1):
                if not res[r][c]:
                    bits.append(mat[r][c])
        col -= 2
        up = not up
    mode = int("".join(map(str, bits[0:4])), 2)
    n = int("".join(map(str, bits[4:12])), 2)
    out = bytes(int("".join(map(str, bits[12 + 8 * i:20 + 8 * i])), 2) for i in range(n))
    return mode, out


@pytest.mark.parametrize("text", [
    "x", "NetSpectre", "http://100.64.0.1:8737/#clave",
    "http://100.64.9.9:8737/#Xy3k9Qp",
    "A" * 40,
])
def test_se_puede_volver_a_leer(text):
    mode, out = read_single_block(text)
    assert mode == 4 and out == text.encode("utf-8")   # modo byte, y el texto intacto


def test_forma_basica():
    g = qr.matrix("http://100.64.0.1:8737/#clave")
    assert len(g) == len(g[0]) and (len(g) - 17) % 4 == 0        # cuadrado, tamaño válido
    assert all(v in (0, 1) for row in g for v in row)
    # los tres ojos están (esquina = 7x7 con borde oscuro)
    for br, bc in ((0, 0), (0, len(g) - 7), (len(g) - 7, 0)):
        assert g[br][bc] == 1 and g[br + 1][bc + 1] == 0 and g[br + 2][bc + 2] == 1


@pytest.mark.parametrize("text,mask,size,digest", [
    ("http://100.64.0.1:8737/#testkey0123456789ABCDEF", 3, 33,
     "da644a36beaedf33e35ccd9631201f87980ebf9fb60a563e33f75320429eaabb"),
    ("N" * 90, 5, 41,                                             # v6: cuatro bloques entrelazados
     "5aca868dc63eaa473567f2e49314776f1ac0b7fcaa52062e3f2b4e5e6cf82b45"),
    ("NetSpectre", 0, 21,
     "da11701185454a8fa3f727e4dc7948b61548221fa9d1f2109cd2354ea31ce165"),
])
def test_huella_fija(text, mask, size, digest):
    g = qr.matrix(text, mask=mask)
    assert len(g) == size
    flat = "".join(str(v) for row in g for v in row)
    assert hashlib.sha256(flat.encode()).hexdigest() == digest


def test_el_dibujo_para_la_ventana():
    out = qr.terminal("http://100.64.0.1:8737/#clave")
    assert "\u2580" in out and "\x1b[0m" in out          # medios bloques y reinicio de color
    assert len(out.splitlines()) >= 10


def test_demasiado_largo_avisa():
    with pytest.raises(ValueError):
        qr.matrix("z" * 200)
