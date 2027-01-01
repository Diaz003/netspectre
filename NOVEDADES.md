# Novedades

## 3.2

- **Modo aprender.** En el panel, abre un aparato y enciende «Modo aprender»: te explica cómo te encuentran en la red, paso a paso, y qué miraría un atacante en cada puerta abierta, para que sepas cerrarla. Con fines educativos: úsalo solo en tu red o con permiso.
- **README más claro,** con lo de aprender, el móvil y la consola a la vista, sin tener que desplegar nada.

## 3.1

- **Desde el móvil, fuera de casa.** Con Tailscale, doble clic en `abrir-fuera.bat` (o `python netspectre.py --fuera`) enseña un código QR: lo escaneas con el teléfono y abres el panel de tu red de casa desde cualquier sitio. Al panel solo llegan tus propios aparatos de Tailscale y sigue haciendo falta la clave.

## 3.0

- **Panel en el navegador.** Abres NetSpectre, pulsas «Escanear mi red» y ves cada aparato, qué tiene abierto y cómo arreglarlo. Solo se puede abrir desde tu propio ordenador.
- **Dice qué es cada aparato:** router, móvil, impresora, cámara… y su marca, con la lista de fabricantes de Wireshark. La tabla de marcas de antes tenía errores.
- **Todo en español,** también los consejos y los informes.
- **Consola más fácil:** ya sabe cuál es tu red, `todo` la revisa de principio a fin y te avisa si escribes mal un comando. Los comandos de siempre siguen igual.
- **Doble clic** en `abrir.bat` para empezar.

Si lo usas en scripts: `--plain`, `--json` y los campos del JSON no han cambiado. Los textos que salen por pantalla, sí.

## 2.0

- Reconoce qué hay detrás de cada web con `fingerprint`.
- Arreglos en Windows: puertos cerrados, símbolos y tuberías.

## 1.0

- Consola, puertos TCP y UDP, riesgos, perfiles e informes.
