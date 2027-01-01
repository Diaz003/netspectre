<div align="center">

# NetSpectre

**¿Quién hay en tu red?** Encuentra los aparatos conectados, mira qué tienen abierto y cómo cerrarlo.

[**Probar la demo**](https://diaz003.github.io/netspectre/) · [Consola](https://diaz003.github.io/netspectre/guide.html) · [Novedades](NOVEDADES.md)

<a href="https://diaz003.github.io/netspectre/"><img src="docs/demo.gif" alt="NetSpectre escaneando una red de ejemplo: un fantasma ilumina los aparatos según los encuentra y avisa de los peligrosos" width="100%"></a>

<sub>Demo en vivo con una red inventada: pruébala entera y aprende cómo te encontrarían, sin escanear nada.</sub>

</div>

## Empezar

1. Instala [Python](https://www.python.org/downloads/).
2. [Descarga NetSpectre](https://github.com/Diaz003/netspectre/archive/refs/heads/main.zip) y descomprímelo.
3. Doble clic en `abrir.bat`. En Mac o Linux, `sh abrir.sh`.

Se abre en el navegador. Pulsa **Escanear mi red** y ya está.

> [!WARNING]
> Úsalo **solo en tu red o con permiso**. Escanear la red de otra persona es ilegal. Para probarlo sin tocar nada, usa [la demo](https://diaz003.github.io/netspectre/): lleva una red de ejemplo y no escanea nada.

## Así se ve

<p align="center">
  <img src="docs/captura-pc.png" width="100%" alt="La lista de aparatos de la red con su riesgo y, al lado, una Raspberry Pi con la base de datos Redis marcada como peligro y cómo arreglarla">
</p>

<p align="center">
  <img src="docs/captura-movil.png" width="43%" alt="La misma lista de aparatos en el móvil">
  &nbsp;&nbsp;
  <img src="docs/captura-arreglo.png" width="43%" alt="En el móvil, un aparato abierto con el riesgo y cómo cerrarlo">
</p>

<div align="center"><sub>Cada aparato con su riesgo y cómo cerrarlo. En el ordenador y en el móvil.</sub></div>

## 🎓 Aprende cómo te encontrarían

NetSpectre no solo te dice qué tienes abierto: te enseña **cómo daría contigo un atacante y cómo cerrarle la puerta**. Abre un aparato y activa **Modo aprender**: verás, paso a paso, cómo se te descubre en la red y qué miraría alguien en cada puerta abierta.

La idea es sencilla: para defenderte, primero hay que entender cómo piensa quien ataca. Y en la página [**Aprende**](https://diaz003.github.io/netspectre/aprende.html) tienes lo básico de ciberseguridad, cómo se cierra cada puerta y dónde practicar de forma legal.

> **Con fines educativos.** Úsalo **solo en tu red o con permiso**; mirar la de otra persona es ilegal. No nos hacemos responsables del mal uso.

## 📱 Verlo desde el móvil, fuera de casa

Con [Tailscale](https://tailscale.com) en el ordenador y en el móvil, abres el panel desde el teléfono estés donde estés. En el ordenador de casa (encendido), **doble clic en `abrir-fuera.bat`** (en Mac o Linux, `sh abrir-fuera.sh`). Sale un **código QR**: apúntale la cámara del móvil y se abre tu red de casa.

Solo llegan tus propios aparatos de Tailscale, y sigue haciendo falta la clave. Si prefieres la consola: `python netspectre.py --fuera`.

## ⌨️ Prefiero la consola

```bash
python netspectre.py --console
```

Escribe `todo` para revisar tu red entera. [Aquí están todos los comandos](https://diaz003.github.io/netspectre/guide.html), con lo que enseña cada uno.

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
