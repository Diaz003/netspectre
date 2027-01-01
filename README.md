<div align="center">

# NetSpectre

**¿Quién hay en tu red?** Encuentra los aparatos conectados, mira qué tienen abierto y cómo cerrarlo.

[**Probar la demo**](https://diaz003.github.io/netspectre/) · [Consola](https://diaz003.github.io/netspectre/guide.html) · [Novedades](NOVEDADES.md)

<a href="https://diaz003.github.io/netspectre/"><img src="docs/demo.gif" alt="NetSpectre escaneando una red de ejemplo: un fantasma ilumina los aparatos según los encuentra y avisa de los peligrosos" width="100%"></a>

<sub>Es la demo, con una red inventada.</sub>

</div>

## Empezar

1. Instala [Python](https://www.python.org/downloads/).
2. [Descarga NetSpectre](https://github.com/Diaz003/netspectre/archive/refs/heads/main.zip) y descomprímelo.
3. Doble clic en `abrir.bat`. En Mac o Linux, `sh abrir.sh`.

Se abre en el navegador. Pulsa **Escanear mi red** y ya está.

> [!WARNING]
> Úsalo solo en redes tuyas o con permiso. Escanear redes ajenas puede ser delito.

<details>
<summary><b>Prefiero la consola</b></summary>

```bash
python netspectre.py --console
```

Escribe `todo` para revisar tu red entera. [Aquí están todos los comandos](https://diaz003.github.io/netspectre/guide.html), con lo que enseña cada uno.

</details>

<details>
<summary><b>Usarlo en scripts</b></summary>

```bash
# escanea, lo enseña y sale
python netspectre.py --plain -t 192.168.1.0/24

# el informe en JSON
python netspectre.py --plain --json -t 192.168.1.0/24 > informe.json

# falla si hay algún peligro
python netspectre.py --plain -t 192.168.1.0/24 --max-high 0
```

</details>

<details>
<summary><b>Reconocer qué hay en cada web</b></summary>

NetSpectre funciona sin instalar nada más. Si quieres que además reconozca routers, discos en red y otros paneles web, instala esto:

```bash
pip install -r requirements.txt
```

</details>

<details>
<summary><b>Cómo funciona</b></summary>

- **Aparatos:** llama a unos cuantos puertos de cada dirección. Si alguien acepta o rechaza la llamada, está encendido. Los que se esconden salen por la tabla de vecinos del sistema (ARP).
- **Puertos:** se conecta a cada uno y lee lo que contesta. En UDP solo cuenta como abierto si contesta.
- **Qué es cada cosa:** lo deduce por el nombre, la marca y los puertos. Puede equivocarse.
- **El panel:** solo se abre desde tu ordenador, con una clave nueva cada vez, y solo escanea redes privadas. Lo que encuentra no sale de tu ordenador.

</details>

<details>
<summary><b>Tocar el código</b></summary>

- `netspectre.py`: el escáner y la consola
- `panel.py`: lo que sirve el panel
- `index.html`: el panel, que también es la demo
- `http_fingerprinter.py`: reconoce las webs
- `marcas.txt`: fabricantes, de la lista de Wireshark
- `dev/`: rehace la demo, la guía y las marcas

```bash
pip install pytest aiohttp
python -m pytest
```

</details>
