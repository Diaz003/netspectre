# -*- coding: utf-8 -*-
"""Un código QR hecho a mano, sin librerías, para enseñarlo en la ventana.

Solo lo justo para NetSpectre: modo byte, corrección media (M) y versiones 1 a 6.
Con eso cabe de sobra la dirección del panel. Se pinta con medios bloques y fondo
propio, así sale oscuro sobre claro y el móvil lo lee aunque la ventana sea negra.
"""

from __future__ import annotations

# --- cuántos datos caben y cómo se parten en bloques, para el nivel M ---
DATA_CODEWORDS = {1: 16, 2: 28, 3: 44, 4: 64, 5: 86, 6: 108}
EC_PER_BLOCK = {1: 10, 2: 16, 3: 26, 4: 18, 5: 24, 6: 16}
# bloques: lista de (cuántos bloques, datos por bloque)
BLOCKS = {1: [(1, 16)], 2: [(1, 28)], 3: [(1, 44)], 4: [(2, 32)], 5: [(2, 43)], 6: [(4, 27)]}
# centro del único cuadro de alineación (v1 no tiene)
ALIGN = {1: 0, 2: 18, 3: 22, 4: 26, 5: 30, 6: 34}


# ============================================================
#  Cuerpo finito GF(256), para la corrección de errores
# ============================================================
_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _generator(n: int) -> list[int]:
    """El polinomio generador de grado n (mayor grado primero)."""
    g = [1]
    for i in range(n):
        out = [0] * (len(g) + 1)
        for j, coef in enumerate(g):
            out[j] ^= coef
            out[j + 1] ^= _mul(coef, _EXP[i])
        g = out
    return g


def _ec_codewords(data: list[int], n: int) -> list[int]:
    """Los n bytes de corrección de un bloque de datos."""
    g = _generator(n)
    res = list(data) + [0] * n
    for i in range(len(data)):
        coef = res[i]
        if coef:
            for j in range(n + 1):
                res[i + j] ^= _mul(g[j], coef)
    return res[len(data):]


# ============================================================
#  Los datos en bits y en bytes
# ============================================================
def _choose_version(n_bytes: int) -> int:
    for v in range(1, 7):
        if 4 + 8 + 8 * n_bytes <= DATA_CODEWORDS[v] * 8:   # modo byte, contador de 8 bits
            return v
    raise ValueError("el texto es demasiado largo para este QR")


def _encode_data(raw: bytes, version: int) -> list[int]:
    bits: list[int] = []

    def put(val: int, n: int) -> None:
        for k in range(n - 1, -1, -1):
            bits.append((val >> k) & 1)

    put(0b0100, 4)                      # modo byte
    put(len(raw), 8)                    # contador (8 bits para v1-9)
    for b in raw:
        put(b, 8)
    cap = DATA_CODEWORDS[version] * 8
    put(0, min(4, cap - len(bits)))     # terminador
    while len(bits) % 8:                # hasta byte entero
        bits.append(0)
    pads = (0xEC, 0x11)
    i = 0
    while len(bits) < cap:
        put(pads[i % 2], 8)
        i += 1
    return [int("".join(str(b) for b in bits[k:k + 8]), 2) for k in range(0, len(bits), 8)]


def _interleave(data_cw: list[int], version: int) -> list[int]:
    blocks: list[tuple[list[int], list[int]]] = []
    idx = 0
    for count, dcw in BLOCKS[version]:
        for _ in range(count):
            chunk = data_cw[idx:idx + dcw]
            idx += dcw
            blocks.append((chunk, _ec_codewords(chunk, EC_PER_BLOCK[version])))
    out: list[int] = []
    for i in range(max(len(b[0]) for b in blocks)):
        for data, _ in blocks:
            if i < len(data):
                out.append(data[i])
    for i in range(max(len(b[1]) for b in blocks)):
        for _, ec in blocks:
            if i < len(ec):
                out.append(ec[i])
    return out


# ============================================================
#  El dibujo
# ============================================================
def _base_matrix(version: int) -> tuple[list[list[int]], list[list[bool]], int]:
    """La rejilla con los patrones fijos puestos y marcados como reservados."""
    size = 17 + 4 * version
    mat = [[0] * size for _ in range(size)]
    res = [[False] * size for _ in range(size)]

    def put(r: int, c: int, val: int) -> None:
        mat[r][c] = val
        res[r][c] = True

    # tres ojos (finder) con su separador claro
    for br, bc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for i in range(-1, 8):
            for j in range(-1, 8):
                r, c = br + i, bc + j
                if 0 <= r < size and 0 <= c < size:
                    inside = 0 <= i <= 6 and 0 <= j <= 6
                    ring = i in (0, 6) or j in (0, 6)
                    core = 2 <= i <= 4 and 2 <= j <= 4
                    put(r, c, 1 if inside and (ring or core) else 0)
    # líneas de sincronía
    for k in range(8, size - 8):
        put(6, k, 1 if k % 2 == 0 else 0)
        put(k, 6, 1 if k % 2 == 0 else 0)
    # módulo siempre oscuro
    put(size - 8, 8, 1)
    # cuadro de alineación (uno solo, en (N,N); v1 no lleva)
    n = ALIGN[version]
    if n:
        for i in range(-2, 3):
            for j in range(-2, 3):
                edge = max(abs(i), abs(j))
                put(n + i, n + j, 1 if edge != 1 else 0)
    # huecos del formato: reservados, se escriben según la máscara
    for k in range(9):
        res[8][k] = True
        res[k][8] = True
    for k in range(8):
        res[8][size - 1 - k] = True
        res[size - 1 - k][8] = True
    return mat, res, size


_MASKS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
)


def _place_data(mat: list[list[int]], res: list[list[bool]], codewords: list[int]) -> None:
    size = len(mat)
    bits = [(cw >> k) & 1 for cw in codewords for k in range(7, -1, -1)]
    pos = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:                 # la columna de sincronía se salta
            col -= 1
        for r in (range(size - 1, -1, -1) if upward else range(size)):
            for c in (col, col - 1):
                if not res[r][c]:
                    mat[r][c] = bits[pos] if pos < len(bits) else 0
                    pos += 1
        col -= 2
        upward = not upward


def _format_bits(mask: int) -> int:
    """15 bits: nivel M (00) + máscara, con BCH(15,5) y la máscara fija 0x5412."""
    data = (0b00 << 3) | mask
    v = data << 10
    for i in range(4, -1, -1):
        if v & (1 << (i + 10)):
            v ^= 0x537 << i
    return ((data << 10) | v) ^ 0x5412


def _write_format(grid: list[list[int]], mask: int) -> None:
    size = len(grid)
    bits = _format_bits(mask)

    def gb(i: int) -> int:
        return (bits >> i) & 1

    # copia 1, pegada al ojo de arriba-izquierda
    for i in range(6):
        grid[i][8] = gb(i)
    grid[7][8] = gb(6)
    grid[8][8] = gb(7)
    grid[8][7] = gb(8)
    for i in range(9, 15):
        grid[8][14 - i] = gb(i)
    # copia 2, repartida por los otros dos ojos
    for i in range(8):
        grid[8][size - 1 - i] = gb(i)
    for i in range(8, 15):
        grid[size - 15 + i][8] = gb(i)
    grid[size - 8][8] = 1            # módulo siempre oscuro


def _penalty(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    cols = [[grid[r][c] for r in range(size)] for c in range(size)]
    # regla 1: tiras de 5 o más del mismo color
    for line in list(grid) + cols:
        run = 1
        for i in range(1, size):
            if line[i] == line[i - 1]:
                run += 1
            else:
                score += run - 2 if run >= 5 else 0
                run = 1
        score += run - 2 if run >= 5 else 0
    # regla 2: bloques 2x2
    for r in range(size - 1):
        for c in range(size - 1):
            if grid[r][c] == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    # regla 3: el patrón parecido a un ojo
    pats = ([1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0], [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1])
    for r in range(size):
        for c in range(size - 10):
            if [grid[r][c + k] for k in range(11)] in pats:
                score += 40
            if [grid[c + k][r] for k in range(11)] in pats:
                score += 40
    # regla 4: proporción de oscuro cerca del 50%
    dark = sum(sum(row) for row in grid)
    ratio = dark * 100 // (size * size)
    score += min(abs(ratio // 5 * 5 - 50), abs((ratio // 5 + 1) * 5 - 50)) // 5 * 10
    return score


def _render(mat: list[list[int]], res: list[list[bool]], mask: int) -> list[list[int]]:
    size = len(mat)
    cond = _MASKS[mask]
    grid = [row[:] for row in mat]
    for r in range(size):
        for c in range(size):
            if not res[r][c] and cond(r, c):
                grid[r][c] ^= 1
    _write_format(grid, mask)
    return grid


def matrix(text: str, mask: int | None = None, version: int | None = None) -> list[list[int]]:
    """El QR del texto como filas de 0 (claro) y 1 (oscuro)."""
    raw = text.encode("utf-8")
    ver = version or _choose_version(len(raw))
    mat, res, _ = _base_matrix(ver)
    _place_data(mat, res, _interleave(_encode_data(raw, ver), ver))
    if mask is None:
        mask = min(range(8), key=lambda m: _penalty(_render(mat, res, m)))
    return _render(mat, res, mask)


def terminal(text: str, quiet: int = 4) -> str:
    """El QR listo para print(): medios bloques, oscuro sobre claro, con su margen."""
    grid = matrix(text)
    size = len(grid)
    rows = [[0] * (size + 2 * quiet) for _ in range(quiet)]
    for line in grid:
        rows.append([0] * quiet + line + [0] * quiet)
    rows += [[0] * (size + 2 * quiet) for _ in range(quiet)]
    if len(rows) % 2:
        rows.append([0] * len(rows[0]))
    out = []
    for i in range(0, len(rows), 2):
        line = []
        for t, b in zip(rows[i], rows[i + 1]):
            fg = "30" if t else "37"          # 30 negro, 37 blanco
            bg = "40" if b else "47"          # 40 fondo negro, 47 fondo blanco
            line.append(f"\x1b[{fg};{bg}m\u2580")
        out.append("".join(line) + "\x1b[0m")
    return "\n".join(out)
