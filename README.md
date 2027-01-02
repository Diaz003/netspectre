<div align="center">

# NetSpectre

**¿Quién hay en tu red?** Encuentra los aparatos conectados, mira qué tienen abierto y cómo cerrarlo.

[**Probar la demo**](https://diaz003.github.io/netspectre/) · [Aprende](https://diaz003.github.io/netspectre/aprende.html) · [Consola](https://diaz003.github.io/netspectre/guide.html) · [Novedades](NOVEDADES.md)

<a href="https://diaz003.github.io/netspectre/"><img src="docs/demo.gif" alt="NetSpectre escaneando una red de ejemplo: un fantasma con un farol ilumina los aparatos según los encuentra, y al final salen diez aparatos y tres peligros" width="100%"></a>

</div>

## Empezar

1. Instala [Python](https://www.python.org/downloads/).
2. [Descarga NetSpectre](https://github.com/Diaz003/netspectre/archive/refs/heads/main.zip) y descomprímelo.
3. Doble clic en `abrir.bat`. En Mac o Linux, `sh abrir.sh`.

Se abre en el navegador. Pulsa **Escanear mi red** y ya está.

> [!WARNING]
> Úsalo **solo en tu red o con permiso**: escanear la de otra persona es ilegal. Es para aprender a defenderte, y no nos hacemos responsables del mal uso.

## Te dice qué arreglar

Lo rojo, primero. Cada aparato te cuenta qué tiene abierto y cómo cerrarlo, y nada de eso sale de tu ordenador.

<img src="docs/captura-pc.png" width="100%" alt="La lista de aparatos de la red con su riesgo y, al lado, una Raspberry Pi con la base de datos Redis marcada como peligro y cómo arreglarla">

## Aprende a cerrar las puertas

Cada servicio abierto es una puerta. [**Entra y cierra las cinco**](https://diaz003.github.io/netspectre/aprende.html): verás qué busca quien ataca y dónde practicar de forma legal.

<a href="https://diaz003.github.io/netspectre/aprende.html"><img src="docs/aprende.gif" width="100%" alt="Un pasillo de noche con cinco puertas abiertas y unos ojos rojos dentro. El fantasma las va cerrando con candado y, al final, se enciende la luz"></a>

## Llévalo en el móvil

Mira la red de tu casa desde cualquier sitio. Con [Tailscale](https://tailscale.com) en el móvil y en el ordenador, que tiene que estar encendido, doble clic en `abrir-fuera.bat` y apunta la cámara al código QR. En Mac o Linux, `sh abrir-fuera.sh`.

<p align="center">
  <img src="docs/captura-movil.png" width="45%" alt="La lista de aparatos en el móvil">
  &nbsp;&nbsp;
  <img src="docs/captura-arreglo.png" width="45%" alt="En el móvil, un aparato abierto con su riesgo y cómo cerrarlo">
</p>

## O escribe

Con `python netspectre.py --console` tienes lo mismo sin ratón. Escribe `todo` y revisa la red entera. [Aquí están todos los comandos](https://diaz003.github.io/netspectre/guide.html).

<a href="https://diaz003.github.io/netspectre/guide.html"><img src="docs/consola.png" width="100%" alt="La consola con el comando hosts: una tabla con los diez aparatos de la red de ejemplo, su nombre, su marca y su MAC"></a>

<br>

<details>
<summary><b>Para curiosos: cómo funciona por dentro</b></summary>

- **Aparatos:** llama a unos cuantos puertos de cada dirección. Si alguien acepta o rechaza la llamada, está encendido. Los que se esconden salen por la tabla de vecinos del sistema (ARP).
- **Puertos:** se conecta a cada uno y lee lo que contesta. En UDP solo cuenta como abierto si contesta.
- **Qué es cada cosa:** lo deduce por el nombre, la marca y los puertos. Puede equivocarse.
- **El panel:** pide una clave nueva cada vez y solo escanea redes privadas. Se abre en tu ordenador y, si usas Tailscale, en tus propios aparatos.
- **Las webs:** para que reconozca también routers, discos en red y otros paneles, `pip install -r requirements.txt`.

Si quieres tocar el código, `netspectre.py` es el escáner y la consola, `panel.py` sirve el panel e `index.html` es lo que se ve. Los tests:

```bash
pip install pytest aiohttp
python -m pytest
```

</details>
